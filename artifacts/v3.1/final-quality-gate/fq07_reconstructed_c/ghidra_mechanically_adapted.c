#include "ghidra_defs.h"
#include <math.h>

__declspec(dllexport) int sb_arith_ops(uint param_1,uint param_2);
__declspec(dllexport) uint sb_bitwise_ops(uint param_1,byte param_2);
__declspec(dllexport) int sb_branch_classify(int param_1,int param_2);
__declspec(dllexport) uint sb_buffer_crc_xor(longlong param_1,uint param_2,byte param_3);
__declspec(dllexport) uint sb_loop_sum(uint param_1,uint param_2);
__declspec(dllexport) ulonglong sb_signed_cmp(int param_1,int param_2);
__declspec(dllexport) uint sb_struct_eval(int *param_1);
__declspec(dllexport) ulonglong sb_switch_calc(undefined4 param_1,uint param_2,uint param_3);
__declspec(dllexport) undefined8 sb_unsigned_cmp(uint param_1,uint param_2);
uint FUN_180001070(longlong param_1,int param_2);
uint FUN_180001060(longlong param_1,uint param_2);

__declspec(dllexport) int sb_arith_ops(uint param_1,uint param_2) {
  uint uVar1;
  uint uVar2;
  
                    /* 0x10e0  2  sb_arith_ops */
  uVar2 = param_1 + param_2 * 5;
  uVar1 = (param_2 & 7) + 1;
  return uVar2 % uVar1 + (uVar2 - (param_1 >> 1)) / uVar1;
}

__declspec(dllexport) uint sb_bitwise_ops(uint param_1,byte param_2) {
                    /* 0x1110  3  sb_bitwise_ops */
  if ((param_2 & 0x1f) != 0) {
    param_1 = param_1 << (param_2 & 0x1f) | param_1 >> 0x20 - (param_2 & 0x1f);
  }
  return (param_1 ^ 0x55aa00ff) & 0xfffff0ff;
}

__declspec(dllexport) int sb_branch_classify(int param_1,int param_2) {
  int iVar1;
  
                    /* 0x1130  4  sb_branch_classify */
  if (param_1 < 0) {
    if (param_2 < 0) {
      param_2 = -param_2;
    }
    return param_1 + param_2;
  }
  if (param_1 == 0) {
    return param_2 * 2;
  }
  iVar1 = (param_2 - param_1) + 0x14;
  if (param_2 < param_1) {
    iVar1 = (param_1 - param_2) + 10;
  }
  return iVar1;
}

__declspec(dllexport) uint sb_buffer_crc_xor(longlong param_1,uint param_2,byte param_3) {
  byte *pbVar1;
  uint uVar2;
  ulonglong uVar3;
  uint uVar4;
  
                    /* 0x1170  5  sb_buffer_crc_xor */
  if (param_1 == 0) {
    return 0;
  }
  uVar3 = 0;
  uVar4 = 0x811c9dc5;
  if (param_2 != 0) {
    do {
      pbVar1 = (byte *)(param_1 + uVar3);
      uVar2 = (int)uVar3 + 1;
      uVar3 = (ulonglong)uVar2;
      uVar4 = ((param_3 ^ *pbVar1) ^ uVar4) * 0x1000193;
    } while (uVar2 < param_2);
  }
  return uVar4;
}

__declspec(dllexport) uint sb_loop_sum(uint param_1,uint param_2) {
  uint uVar1;
  uint uVar2;
  
                    /* 0x11e0  7  sb_loop_sum */
  uVar2 = 1;
  if (param_1 != 0) {
    do {
      uVar1 = (param_2 >> 3) + uVar2;
      uVar2 = uVar2 + 1;
      param_2 = uVar1 ^ param_2 * 0x11;
    } while (uVar2 <= param_1);
  }
  return param_2;
}

__declspec(dllexport) ulonglong sb_signed_cmp(int param_1,int param_2) {
                    /* 0x1210  8  sb_signed_cmp */
  if (param_1 < param_2) {
    return 0xffffffff;
  }
  return (ulonglong)(param_2 < param_1);
}

__declspec(dllexport) uint sb_struct_eval(int *param_1) {
  uint uVar1;
  uint uVar2;
  
                    /* 0x1230  9  sb_struct_eval */
  if (param_1 == (int *)0x0) {
    return 0xffffffff;
  }
  uVar2 = (uint)*(ushort *)((longlong)param_1 + 10) * param_1[1] + *param_1;
  uVar1 = uVar2 ^ 0x1234;
  if ((*(byte *)(param_1 + 2) & 1) == 0) {
    uVar1 = uVar2;
  }
  return uVar1;
}

__declspec(dllexport) ulonglong sb_switch_calc(undefined4 param_1,uint param_2,uint param_3) {
                    /* 0x1260  10  sb_switch_calc */
  switch(param_1) {
  case 0:
    return (ulonglong)(param_2 + param_3);
  case 1:
    return (ulonglong)(param_2 - param_3);
  case 2:
    return (ulonglong)(param_2 * param_3);
  case 3:
    return (ulonglong)(param_2 ^ param_3);
  case 4:
    return (ulonglong)(param_3 + param_2 * 4);
  case 5:
    break;
  default:
    return 0xffffffff;
  }
  if (param_3 == 0) {
    return 0xfffffc19;
  }
  return (longlong)(int)param_2 / (longlong)(int)param_3 & 0xffffffff;
}

__declspec(dllexport) undefined8 sb_unsigned_cmp(uint param_1,uint param_2) {
  undefined8 uVar1;
  
                    /* 0x12d0  11  sb_unsigned_cmp */
  if (param_1 < param_2) {
    return 10;
  }
  uVar1 = 0x1e;
  if (param_2 < param_1) {
    uVar1 = 0x14;
  }
  return uVar1;
}

uint FUN_180001070(longlong param_1,int param_2) {
  return (param_2 + *(int *)(param_1 + 8)) * 3 ^ *(uint *)(param_1 + 0x10);
}

uint FUN_180001060(longlong param_1,uint param_2) {
  return param_2 ^ *(uint *)(param_1 + 8);
}

