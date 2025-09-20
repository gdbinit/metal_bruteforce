<p align="center"><img src="images/nfo.png"></p>

## About

A Metal based 40-bit RC4 bruteforcer.

(c) fG!, 2025 - reverser@put.as - [https://reverse.put.as](https://reverse.put.as)

Real PVK files available from the APT Down - The North Korea Files leak
* https://phrack.org/issues/72/7_md#article
* https://ddosecrets.com/article/apt-down-the-north-korea-files

Reference blogpost: https://reverse.put.as/2025/08/24/rc4bruteforce/

Code originally LLM generated. Of course it appeared to work fine except it wasn't and needed manual debugging, fixing, and small optimizations. That's what we get with stochastic parrots :P.

## Greetings

The put.as team, Saber + cyb0rg, #dc351, 0xOpoSec, and all the good friends around the world.

A special fuck you 🖕 to all APTs.

## Usage

```bash
./metal_bruteforce
```

If everything went ok you should have the 40 bit key printed. Now you can use it with [pvk_decrypt](https://github.com/gdbinit/pvk_decrypt) to decrypt and then manipulate with OpenSSL.

For example the 2005 key from the leak takes 1 hour and 42 minutes to bruteforce on a base Mac Mini M4.

## Requirements

- A Mac system with Metal support and XCode. Tested on a Mac Mini M4 and Mini M1 (~6x slower!).

- The initial 8 encrypted bytes of an encrypted PVK key file.
