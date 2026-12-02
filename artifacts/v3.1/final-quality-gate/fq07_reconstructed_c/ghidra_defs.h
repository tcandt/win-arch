#pragma once
#include <stdint.h>
#include <stddef.h>
typedef uint8_t undefined1, byte, uchar;
typedef uint16_t undefined2, ushort;
typedef uint32_t undefined4, uint, dword;
typedef uint64_t undefined8, ulonglong;
typedef int64_t longlong;
typedef uint8_t undefined;
typedef int32_t bool32;
#define __thiscall
#define __cdecl
#define CONCAT44(hi, lo) (((uint64_t)(uint32_t)(hi) << 32) | (uint32_t)(lo))
#define ZEXT48(x) ((uint64_t)(uint32_t)(x))
#define SEXT48(x) ((int64_t)(int32_t)(x))
#define SUB84(x, off) ((uint32_t)(((uint64_t)(x)) >> ((off) * 8)))
#define SUB81(x, off) ((uint8_t)(((uint64_t)(x)) >> ((off) * 8)))
