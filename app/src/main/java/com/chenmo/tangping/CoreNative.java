package com.chenmo.tangping;

final class CoreNative {
    static {
        System.loadLibrary("core");
    }

    static native boolean init();
    static native byte[] fetch(String path);
    static native String bridge(String token, int op, String arg);
}
