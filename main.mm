/*
 __  __      _        _                            
|  \/  | ___| |_ __ _| |                           
| |\/| |/ _ \ __/ _` | |                           
| |  | |  __/ || (_| | |                           
|_|__|_|\___|\__\__,_|_|     __                    
  | __ ) _ __ _   _| |_ ___ / _| ___  _ __ ___ ___ 
  |  _ \| '__| | | | __/ _ \ |_ / _ \| '__/ __/ _ \
  | |_) | |  | |_| | ||  __/  _| (_) | | | (_|  __/
  |____/|_|   \__,_|\__\___|_|  \___/|_|  \___\___|

A small Metal based 40-bit RC4 bruteforcer

(c) fG!, 2025, All rights reserved.
reverser@put.as - https://reverse.put.as

Real PVK files available from the APT Down - The North Korea Files leak
https://phrack.org/issues/72/7_md#article
https://ddosecrets.com/article/apt-down-the-north-korea-files

Reference blogpost: https://reverse.put.as/2025/08/24/rc4bruteforce/

Kudos to Saber + cyb0rg for this leak :-)

This program is free software: you can redistribute it and/or modify 
it under the terms of the GNU General Public License as published by 
the Free Software Foundation, either version 3 of the License, or 
(at your option) any later version.

This program is distributed in the hope that it will be useful, but 
WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License 
for more details.

You should have received a copy of the GNU General Public License along 
with this program. If not, see <https://www.gnu.org/licenses/>.

*/
#import <Metal/Metal.h>
#import <Foundation/Foundation.h>
#import <simd/simd.h>
#include <getopt.h>

#define KEY_SIZE 16
#define DATA_LEN 8
// the GPU batch rate between 1 << 20 and 1 << 24 appears optimal
#define THREADS_PER_BATCH (1 << 24)

// test vector encrypted with key: 000FFEEDD00000000000000000000000
// this should take some 3 secs to crack on a base M4
uint8_t ciphertext_test[DATA_LEN] = { 0x81,0x0a,0x6d,0x6b,0xe9,0xd2,0xd1,0x37 };
uint8_t known_plaintext_test[DATA_LEN] = { 'S', 'E', 'C', 'R', 'E', 'T', 'S', '!' };

// Set your actual data here
// 2005 key - takes almost 2hrs on a M4
// for a faster test change the variable 'start_base' to 0x6E00000000 (closer to the real key)
uint8_t ciphertext[DATA_LEN] = {0x7d,0x4d,0x51,0x32,0x60,0xdf,0x22,0xe3};
// "RSA2"+0x800
// this needs to be modified to 0x400 for 1024 bit keys
uint8_t known_plaintext[DATA_LEN] = {0x52,0x53,0x41,0x32,0x00,0x08,0x00,0x00};

// the base address where to start cracking - usually 0, can be made closer to the real one while testing
uint64_t start_base = 0x6E00000000;

// structures to exchange data with the GPU
struct input {
    uint8_t ciphertext[DATA_LEN];
    uint8_t known_plaintext[DATA_LEN];
    uint64_t offset;
};

struct output {
    uint32_t found;
    uint8_t key[KEY_SIZE];
};

void header(void)
{
    printf("--------------------------------------------\n");
    printf("    40-bit RC4 Metal based bruteforcer\n");
    printf("    (c) fG!, 2025, All rights reserved.\n");
    printf("  reverser@put.as - https://reverse.put.as\n");
    printf("--------------------------------------------\n");
    printf("\n");
}

void help(const char *name)
{
    printf(
           "Usage: %s [-t] -h]\n\n"
           "Command options:\n"
           "  -t, --test       Run test vector to make sure everything works\n"
           "\n", name);
}

int main(int argc, const char *argv[]) {
    header();
    // required structure for long options
    static struct option long_options[]={
        { "test", no_argument, NULL, 't' },
        { "help", no_argument, NULL, 'h' },
        { NULL, 0, NULL, 0 }
    };
    int option_index = 0;
    int c = 0;
    int do_test = 0;
    while ((c = getopt_long (argc, (char * const*)argv, "ht", long_options, &option_index)) != -1)
    {
        switch (c)
        {
            case 't':
                do_test = 1;
                break;
            case 'h':
                help(argv[0]);
                exit(0);
            default:
                break;
        }
    }
    @autoreleasepool {
        NSError *err = nil;
        // finds a GPU - let's assume there is only a single GPU
        id <MTLDevice> device = MTLCreateSystemDefaultDevice();
        if (device == nil) {
            printf("ERROR: Failed to create GPU device.\n");
            return EXIT_FAILURE;
        }
        // load the shares - we didn't embed the metal file so load from path instead
        // solution for a CLI tool appears to embed the Metal source and compile it before using? meh!
        NSString *myPath = [NSProcessInfo.processInfo.arguments[0] stringByDeletingLastPathComponent];
        NSString *metalLibPath = [NSString stringWithFormat:@"%@/rc4_kernel.metallib", myPath];

        NSURL *libURL = [NSURL fileURLWithPath:metalLibPath];
        id <MTLLibrary> library = [device newLibraryWithURL:libURL error:&err];
        if (library == nil) {
            printf("ERROR: Failed to load Metal library.\n");
            return EXIT_FAILURE;
        }
        id <MTLFunction> function = [library newFunctionWithName:@"rc4_bruteforce"];
        if (function == nil) {
            printf("ERROR: Failed to find the bruteforce function.\n");
            return EXIT_FAILURE;
        }
        // pipeline is what allows to convert the function into MSL 
        id <MTLComputePipelineState> pipeline = [device newComputePipelineStateWithFunction:function error:&err];
        // we send work to the GPU via a queue
        id <MTLCommandQueue> queue = [device newCommandQueue];

        struct input input = {0};
        struct output output = {0};
        // setup the input according to testing or not
        if (do_test) {
            memcpy(input.ciphertext, ciphertext_test, sizeof(input.ciphertext));
            memcpy(input.known_plaintext, known_plaintext_test, sizeof(input.known_plaintext));
            // make sure it's zero when testing
            start_base = 0;
        } else {
            memcpy(input.ciphertext, ciphertext, sizeof(input.ciphertext));
            memcpy(input.known_plaintext, known_plaintext, sizeof(input.known_plaintext));
        }
        
        // Create buffers
        // Allocates a new buffer of a given length and initializes its contents by copying existing data into it.
        // No meaningul speed difference having this outside the loop
        id <MTLBuffer> buf_output = [device newBufferWithBytes:&output 
                                                        length:sizeof(struct output) 
                                                       options:MTLResourceStorageModeShared];
        // the keyspace we want to search
        const uint64_t total_keys = (1ULL << 40);
        uint8_t found_key[KEY_SIZE] = {0};

        // generates a 1 << 24 array (1x1 grid)
        // width, height, depth (3D grid)
        MTLSize gridSize = MTLSizeMake(THREADS_PER_BATCH, 1, 1);
        // printf("Maximum Threads Per Group: %lu\n", pipeline.maxTotalThreadsPerThreadgroup);
        // printf("threadExecutionWidth: %lu\n", pipeline.threadExecutionWidth);
        NSUInteger threadGroupSize = pipeline.maxTotalThreadsPerThreadgroup;
        // always 32 on Apple Silicon GPUs
        NSUInteger w = pipeline.threadExecutionWidth;
        NSUInteger h = pipeline.maxTotalThreadsPerThreadgroup / w;
        // printf("w: %lu h: %lu\n", w, h);
        MTLSize threadgroupSize = MTLSizeMake(w, 16, 1);
        
        bool success = false;
        NSDate *startTime = [NSDate date];
        printf("Cracking...\n");
        // we can move the MTLBuffer here and reuse in the loop
        for (uint64_t base = start_base; base < total_keys; base += THREADS_PER_BATCH) {
            if (output.found) break;
            // create the command buffer to send commands to the GPU
            id <MTLCommandBuffer> cmdBuf = [queue commandBuffer];
            // An interface for dispatching commands to encode in a compute pass.
            id <MTLComputeCommandEncoder> encoder = [cmdBuf computeCommandEncoder];
            // set a new input buffer with the new base offset 
            // done this way doesn't appear to have any meaningful performance impact
            input.offset = base;
            id <MTLBuffer> buf_input = [device newBufferWithBytes:&input
                                                           length:sizeof(struct input)
                                                          options:MTLResourceStorageModeShared];
            // set the inputs to the rc4_bruteforce function
            [encoder setBuffer:buf_input offset:0 atIndex:0];
            [encoder setBuffer:buf_output offset:0 atIndex:1];

            [encoder setComputePipelineState:pipeline];
            // encode the compute command
            [encoder dispatchThreads:gridSize threadsPerThreadgroup:threadgroupSize];
            [encoder endEncoding];
            // submit command to run on the GPU and wait until all work is done
            [cmdBuf commit];
            [cmdBuf waitUntilCompleted];
            // synchronize the buffer since GPU modified it
            // even in shared mode we are responsible for this
            // per docs: 
            // Ensure that all changes you schedule on either the CPU or GPU for 
            // a resource that uses shared memory complete before accessing that 
            // resource on the other processor.
            output = *(struct output*)[buf_output contents];
            // if found was set then we can copy the key from the GPU kernel
            if (output.found) {
                NSTimeInterval elapsed = [[NSDate date] timeIntervalSinceDate:startTime];
                printf("\n");
                printf("✅  Valid key found: ");
                for (int i = 0; i < KEY_SIZE; i++) {
                    printf("%02X", output.key[i]);
                }
                printf("\n");
                printf("🔑  Key to use with pvk_decrypt: 0x%llx\n", *(uint64_t*)output.key);                
                printf("⏱   Key was found in %.3f seconds.\n", elapsed);
                printf("\n");
                success = true;
                break;
            }
            // we can use the GPU data to compute time and rates
            CFTimeInterval elapsed = cmdBuf.GPUEndTime - cmdBuf.GPUStartTime;
            printf("Checked keys up to 0x%010llX. Current rate is %.3f MH/s. \r", base + THREADS_PER_BATCH, (THREADS_PER_BATCH/elapsed)/1000000);
            fflush(stdout);
        }

        if (!success) {
            printf("❌  Key not found in the 2^40 space.\n");
            NSTimeInterval elapsed = [[NSDate date] timeIntervalSinceDate:startTime];
            printf("⏱  Wasted %.3f seconds.\n", elapsed);
        }
    }
    return 0;
}
