#include "obf_str.h"
#include "pak_engine.h"
#include <jni.h>
#include <string>
#include <vector>

static jboolean native_init(JNIEnv*, jclass) {
    return shield::PakEngine::instance().init() ? JNI_TRUE : JNI_FALSE;
}

static jbyteArray native_fetch(JNIEnv* env, jclass, jstring jpath) {
    if (!jpath) return nullptr;
    const char* cpath = env->GetStringUTFChars(jpath, nullptr);
    if (!cpath) return nullptr;
    std::string path(cpath);
    env->ReleaseStringUTFChars(jpath, cpath);

    std::vector<uint8_t> data;
    if (!shield::PakEngine::instance().fetch_http_asset(path, data)) {
        return nullptr;
    }
    jbyteArray arr = env->NewByteArray(static_cast<jsize>(data.size()));
    if (arr && !data.empty()) {
        env->SetByteArrayRegion(arr, 0, static_cast<jsize>(data.size()),
                                reinterpret_cast<const jbyte*>(data.data()));
    }
    return arr;
}

static jstring native_bridge(JNIEnv* env, jclass, jstring jtok, jint op, jstring jarg) {
    if (!jtok) return env->NewStringUTF("");
    const char* ctok = env->GetStringUTFChars(jtok, nullptr);
    std::string tok(ctok ? ctok : "");
    if (ctok) env->ReleaseStringUTFChars(jtok, ctok);

    std::string arg;
    if (jarg) {
        const char* carg = env->GetStringUTFChars(jarg, nullptr);
        if (carg) {
            arg.assign(carg);
            env->ReleaseStringUTFChars(jarg, carg);
        }
    }
    std::string res = shield::PakEngine::instance().handle_bridge(tok, static_cast<int>(op), arg);
    return env->NewStringUTF(res.c_str());
}

// Export ONLY JNI_OnLoad; register JNI methods dynamically via RegisterNatives.
extern "C" __attribute__((visibility("default")))
jint JNI_OnLoad(JavaVM* vm, void*) {
    JNIEnv* env = nullptr;
    if (vm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) != JNI_OK || !env) {
        return JNI_ERR;
    }
    std::string cls_name = OBF("com/chenmo/tangping/CoreNative");
    jclass cls = env->FindClass(cls_name.c_str());
    if (!cls) return JNI_ERR;

    std::string m0 = OBF("init"),   s0 = OBF("()Z");
    std::string m1 = OBF("fetch"),  s1 = OBF("(Ljava/lang/String;)[B");
    std::string m2 = OBF("bridge"), s2 = OBF("(Ljava/lang/String;ILjava/lang/String;)Ljava/lang/String;");

    JNINativeMethod methods[] = {
        {m0.c_str(), s0.c_str(), reinterpret_cast<void*>(native_init)},
        {m1.c_str(), s1.c_str(), reinterpret_cast<void*>(native_fetch)},
        {m2.c_str(), s2.c_str(), reinterpret_cast<void*>(native_bridge)},
    };
    if (env->RegisterNatives(cls, methods, 3) != 0) {
        return JNI_ERR;
    }
    return JNI_VERSION_1_6;
}
