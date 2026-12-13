/*
 * SPDX-License-Identifier: MIT
 *
 * OtpUnlock - make Flyme Messaging store SMS verification codes in content://sms.
 * See README.md for the full write-up.
 */

package cn.ppps.otpunlock;

import android.content.ContentValues;
import android.content.Context;
import android.util.Log;

import java.lang.reflect.Field;
import java.lang.reflect.Method;

import io.github.libxposed.api.XposedModule;

/**
 * 目标：Flyme「信息」(com.android.mms) 落库时把 mType==1（验证码）的短信
 * 只写进私有库 mz_mmssms.db，不写系统 content://sms，导致其它 App 读不到。
 *
 * 做法：把验证码识别结果 mType 由 1 降级为 0，使其走普通短信分支。
 * 取件码 mType==4 保持不动。
 */
public class ModuleMain extends XposedModule {

    private static final String TAG = "OtpUnlock";
    private static final String TARGET_PKG = "com.android.mms";
    private static final String DEXUTIL = "cn.com.flyme.smartzip.DexUtil";

    private volatile boolean mPluginHooked = false;

    @Override
    public void onModuleLoaded(ModuleLoadedParam param) {
        log(Log.INFO, TAG, "onModuleLoaded process=" + param.getProcessName()
                + " framework=" + getFrameworkName() + " " + getFrameworkVersion()
                + " api=" + getApiVersion());
    }

    @Override
    public void onPackageLoaded(PackageLoadedParam param) {
        if (!TARGET_PKG.equals(param.getPackageName())) {
            return;
        }
        ClassLoader cl = param.getDefaultClassLoader();
        log(Log.INFO, TAG, "enter " + TARGET_PKG + " cl=" + cl);

        hookDexUtil(cl, "quickParse");
        hookDexUtil(cl, "parse");
        hookInitClass(cl);
        hookBlockGate(cl);
        hookProviderStore(cl);

        log(Log.INFO, TAG, "all hooks installed");
    }

    /** 拦 DexUtil 的公开入口，把验证码降级成普通短信。 */
    private void hookDexUtil(ClassLoader cl, final String name) {
        try {
            Class<?> c = Class.forName(DEXUTIL, false, cl);
            Method m = c.getDeclaredMethod(name, String.class);
            hook(m).intercept(chain -> {
                Object result = chain.proceed();
                if (result == null) {
                    return null;
                }
                int type = getIntField(result, "mType");
                if (type != 1) {
                    return result;
                }
                setIntField(result, "mType", 0);
                log(Log.INFO, TAG, "DexUtil#" + name + " mType 1 -> 0 | in=" + brief(chain.getArg(0)));
                return result;
            });
            log(Log.INFO, TAG, "hooked DexUtil#" + name);
        } catch (Throwable t) {
            log(Log.ERROR, TAG, "hook DexUtil#" + name + " FAILED", t);
        }
    }

    /** 识别插件由独立 DexClassLoader 加载，initClass 之后从 mParser 拿到真实类再 hook。 */
    private void hookInitClass(ClassLoader cl) {
        try {
            Class<?> c = Class.forName(DEXUTIL, false, cl);
            Method m = c.getDeclaredMethod("initClass");
            hook(m).intercept(chain -> {
                Object result = chain.proceed();
                try {
                    Object parser = getField(chain.getThisObject(), "mParser");
                    if (parser != null && !mPluginHooked) {
                        mPluginHooked = true;
                        hookPlugin(parser.getClass());
                    }
                } catch (Throwable t) {
                    log(Log.ERROR, TAG, "capture mParser FAILED", t);
                }
                return result;
            });
            log(Log.INFO, TAG, "hooked DexUtil#initClass");
        } catch (Throwable t) {
            log(Log.ERROR, TAG, "hook initClass FAILED", t);
        }
    }

    private void hookPlugin(Class<?> pluginClass) {
        log(Log.INFO, TAG, "plugin class = " + pluginClass.getName());
        for (Method m : pluginClass.getDeclaredMethods()) {
            if (!"getParseResult".equals(m.getName())) {
                continue;
            }
            try {
                hook(m).intercept(chain -> {
                    Object result = chain.proceed();
                    if (result == null) {
                        return null;
                    }
                    int type = getIntField(result, "mType");
                    if (type != 1) {
                        return result;
                    }
                    setIntField(result, "mType", 0);
                    log(Log.INFO, TAG, "plugin#getParseResult mType 1 -> 0");
                    return result;
                });
                log(Log.INFO, TAG, "hooked plugin#getParseResult");
            } catch (Throwable t) {
                log(Log.ERROR, TAG, "hook plugin " + m + " FAILED", t);
            }
        }
    }

    /** 保险：让安全拦截判定恒为「不拦截」，强制走 provider 写入分支。 */
    private void hookBlockGate(ClassLoader cl) {
        try {
            Class<?> c = Class.forName("com.android.mms.util.h$a", false, cl);
            Method m = c.getDeclaredMethod("a");
            hook(m).intercept(chain -> {
                Object result = chain.proceed();
                if (Boolean.TRUE.equals(result)) {
                    log(Log.INFO, TAG, "block gate a() true -> false");
                    return Boolean.FALSE;
                }
                return result;
            });
            log(Log.INFO, TAG, "hooked util.h$a#a");
        } catch (Throwable t) {
            log(Log.ERROR, TAG, "hook block gate FAILED (可忽略)", t);
        }
    }

    /** 诊断：确认真的执行到了系统短信库写入。 */
    private void hookProviderStore(ClassLoader cl) {
        try {
            Class<?> c = Class.forName("com.android.mms.transaction.SmsReceiverService", false, cl);
            Method m = c.getDeclaredMethod("B", Context.class, ContentValues.class);
            hook(m).intercept(chain -> {
                Object result = chain.proceed();
                try {
                    Object arg = chain.getArg(1);
                    if (arg instanceof ContentValues) {
                        ContentValues cv = (ContentValues) arg;
                        log(Log.INFO, TAG, "PROVIDER INSERT addr=" + cv.getAsString("address")
                                + " uri=" + result
                                + " body=" + brief(cv.getAsString("body")));
                    }
                } catch (Throwable ignored) {
                }
                return result;
            });
            log(Log.INFO, TAG, "hooked SmsReceiverService#B");
        } catch (Throwable t) {
            log(Log.ERROR, TAG, "hook #B FAILED (仅诊断)", t);
        }
    }

    private static int getIntField(Object obj, String name) {
        try {
            Field f = obj.getClass().getField(name);
            return f.getInt(obj);
        } catch (Throwable t) {
            return Integer.MIN_VALUE;
        }
    }

    private static void setIntField(Object obj, String name, int value) {
        try {
            Field f = obj.getClass().getField(name);
            f.setInt(obj, value);
        } catch (Throwable ignored) {
        }
    }

    private static Object getField(Object obj, String name) {
        Class<?> c = obj.getClass();
        while (c != null) {
            try {
                Field f = c.getDeclaredField(name);
                f.setAccessible(true);
                return f.get(obj);
            } catch (NoSuchFieldException e) {
                c = c.getSuperclass();
            } catch (Throwable t) {
                return null;
            }
        }
        return null;
    }

    private static String brief(Object o) {
        if (o == null) {
            return "null";
        }
        String s = String.valueOf(o).replace('\n', ' ').replace('\r', ' ');
        return s.length() > 90 ? s.substring(0, 90) + "..." : s;
    }
}
