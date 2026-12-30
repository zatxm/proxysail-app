//go:build android && cgo

#include <jni.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
extern char *ProxySailAndroidOptions(int64_t);
JNIEXPORT jstring JNICALL Java_org_proxysail_mobile_ProxySailBridge_options(JNIEnv *env, jclass cls, jlong id) {
    char *options = ProxySailAndroidOptions((int64_t)id);
    if (!options) return NULL;
    jstring result = (*env)->NewStringUTF(env, options);
    free(options);
    return result;
}

static JavaVM *vm;
static jclass bridge;

extern void ProxySailHome(char *);
extern int ProxySailAndroidAttached(int64_t, int);
extern void ProxySailAndroidRevoked(int64_t);
extern void ProxySailAndroidNetworkChanged(int64_t);

JNIEXPORT void JNICALL Java_org_proxysail_mobile_ProxySailBridge_init(JNIEnv *env, jclass cls, jstring home) {
    if (vm == NULL) {
        (*env)->GetJavaVM(env, &vm);
        bridge = (*env)->NewGlobalRef(env, cls);
    }
    const char *path = (*env)->GetStringUTFChars(env, home, NULL);
    if (path != NULL) {
        ProxySailHome((char *)path);
        (*env)->ReleaseStringUTFChars(env, home, path);
    }
}

JNIEXPORT jboolean JNICALL Java_org_proxysail_mobile_ProxySailBridge_attached(JNIEnv *env, jclass cls, jlong id, jint fd) {
    return ProxySailAndroidAttached((int64_t)id, fd) ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT void JNICALL Java_org_proxysail_mobile_ProxySailBridge_revoked(JNIEnv *env, jclass cls, jlong id) {
    ProxySailAndroidRevoked((int64_t)id);
}

JNIEXPORT void JNICALL Java_org_proxysail_mobile_ProxySailBridge_networkChanged(JNIEnv *env, jclass cls, jlong id) {
    ProxySailAndroidNetworkChanged((int64_t)id);
}

static JNIEnv *getEnv(int *attached) {
    JNIEnv *env = NULL;
    if (vm == NULL || bridge == NULL) return NULL;
    jint result = (*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6);
    if (result == JNI_EDETACHED) {
        if ((*vm)->AttachCurrentThread(vm, &env, NULL) != JNI_OK) return NULL;
        *attached = 1;
    }
    return result == JNI_OK || *attached ? env : NULL;
}

static int finish(JNIEnv *env, int attached, jboolean result) {
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        result = JNI_FALSE;
    }
    if (attached) (*vm)->DetachCurrentThread(vm);
    return result == JNI_TRUE;
}

static int request(const char *name, int64_t id) {
    int attached = 0;
    JNIEnv *env = getEnv(&attached);
    if (env == NULL) return 0;
    jmethodID method = (*env)->GetStaticMethodID(env, bridge, name, "(J)Z");
    jboolean ok = method ? (*env)->CallStaticBooleanMethod(env, bridge, method, (jlong)id) : JNI_FALSE;
    return finish(env, attached, ok);
}
int lbAndroidStart(int64_t id) { return request("startRequest", id); }
int lbAndroidStop(int64_t id) { return request("stopRequest", id); }
int lbAndroidProtect(int64_t id, int fd) {
    int attached = 0;
    JNIEnv *env = getEnv(&attached);
    if (env == NULL) return 0;
    jmethodID method = (*env)->GetStaticMethodID(env, bridge, "protectSocket", "(JI)Z");
    jboolean ok = method ? (*env)->CallStaticBooleanMethod(env, bridge, method, (jlong)id, (jint)fd) : JNI_FALSE;
    return finish(env, attached, ok);
}
char *lbSecret(const char *ref, const char *value) {
    int attached = 0;
    JNIEnv *env = getEnv(&attached);
    if (!env) return NULL;
    char *result = NULL;
    if ((*env)->PushLocalFrame(env, 4) == 0) {
        jmethodID method = (*env)->GetStaticMethodID(env, bridge, "secret", "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;");
        jstring key = method ? (*env)->NewStringUTF(env, ref) : NULL;
        jstring data = key && value ? (*env)->NewStringUTF(env, value) : NULL;
        if (key && (!value || data)) {
            jstring reply = (*env)->CallStaticObjectMethod(env, bridge, method, key, data);
            if (!(*env)->ExceptionCheck(env) && reply) {
                const char *text = (*env)->GetStringUTFChars(env, reply, NULL);
                if (text) {
                    result = strdup(text);
                    (*env)->ReleaseStringUTFChars(env, reply, text);
                }
            }
        }
        (*env)->PopLocalFrame(env, NULL);
    }
    finish(env, attached, JNI_TRUE);
    return result;
}
int lbAndroidInstall(const char *path, const char *version) {
    int attached = 0;
    JNIEnv *env = getEnv(&attached);
    if (env == NULL) return 0;
    jmethodID method = (*env)->GetStaticMethodID(env, bridge, "installUpdate", "(Ljava/lang/String;Ljava/lang/String;)I");
    jstring file = method ? (*env)->NewStringUTF(env, path) : NULL;
    jstring tag = file ? (*env)->NewStringUTF(env, version) : NULL;
    jint result = tag ? (*env)->CallStaticIntMethod(env, bridge, method, file, tag) : 0;
    if (tag) (*env)->DeleteLocalRef(env, tag);
    if (file) (*env)->DeleteLocalRef(env, file);
    return finish(env, attached, JNI_TRUE) ? result : 0;
}

int lbAndroidOpen(const char *url) {
    int attached = 0;
    JNIEnv *env = getEnv(&attached);
    if (env == NULL) return 0;
    jmethodID method = (*env)->GetStaticMethodID(env, bridge, "openURL", "(Ljava/lang/String;)Z");
    jstring target = method ? (*env)->NewStringUTF(env, url) : NULL;
    jboolean ok = target ? (*env)->CallStaticBooleanMethod(env, bridge, method, target) : JNI_FALSE;
    if (target) (*env)->DeleteLocalRef(env, target);
    return finish(env, attached, ok);
}
int lbAndroidBackground(void) {
    int attached = 0;
    JNIEnv *env = getEnv(&attached);
    if (env == NULL) return 0;
    jmethodID method = (*env)->GetStaticMethodID(env, bridge, "moveToBack", "()Z");
    jboolean ok = method ? (*env)->CallStaticBooleanMethod(env, bridge, method) : JNI_FALSE;
    return finish(env, attached, ok);
}

extern void ProxySailFileResult(char *);

JNIEXPORT void JNICALL Java_org_proxysail_mobile_ProxySailBridge_fileResult(JNIEnv *env, jclass cls, jstring path) {
    const char *value = (*env)->GetStringUTFChars(env, path, NULL);
    if (value) {
        ProxySailFileResult((char *)value);
        (*env)->ReleaseStringUTFChars(env, path, value);
    } else {
        ProxySailFileResult("-");
    }
}

static int chooseFile(const char *path, int photo) {
    int attached = 0;
    JNIEnv *env = getEnv(&attached);
    if (env == NULL) return 0;
    jmethodID method = (*env)->GetStaticMethodID(env, bridge, "chooseFile", "(Ljava/lang/String;Z)Z");
    jstring value = method && path ? (*env)->NewStringUTF(env, path) : NULL;
    jboolean ok = method && (!path || value) ? (*env)->CallStaticBooleanMethod(env, bridge, method, value, (jboolean)photo) : JNI_FALSE;
    if (value) (*env)->DeleteLocalRef(env, value);
    return finish(env, attached, ok);
}

int lbPickFile(int photo) { return chooseFile(NULL, photo); }
int lbSaveFile(const char *path) { return chooseFile(path, 0); }
