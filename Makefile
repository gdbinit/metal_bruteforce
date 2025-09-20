.PHONY: metal_bruteforce

all: metal_bruteforce

metal_bruteforce:
	rm -f rc4_kernel.air rc4_kernel.metallib
	xcrun -sdk macosx metal -c rc4_kernel.metal -o rc4_kernel.air
	xcrun -sdk macosx metallib rc4_kernel.air -o rc4_kernel.metallib
	clang++ -std=c++17 -fobjc-arc -framework Foundation -framework Metal -framework CoreGraphics main.mm -o metal_bruteforce -O2

clean:
	rm rc4_kernel.air rc4_kernel.metallib metal_bruteforce
