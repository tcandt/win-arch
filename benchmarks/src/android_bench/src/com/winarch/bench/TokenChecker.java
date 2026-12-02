package com.winarch.bench;

public final class TokenChecker {
    public static int computeTag(int seed, int salt) {
        int v = (seed ^ 0x5A5A1234) + (salt * 13);
        return ((v << 3) | (v >>> 29)) ^ 0x1337;
    }

    public static boolean verifyRule(String token) {
        return token != null && token.startsWith("WA31-") && token.length() == 12;
    }
}
