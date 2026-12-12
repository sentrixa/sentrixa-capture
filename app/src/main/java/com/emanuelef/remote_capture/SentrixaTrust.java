/*
 * Sentrixa addition to PCAPdroid (GPLv3, same licence as the rest of this app).
 */
package com.emanuelef.remote_capture;

import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.os.Build;

import java.security.MessageDigest;

/** Sentrixa's own apps may drive a capture without the consent prompt: the caller must be Sentrixa Command AND be signed with the Sentrixa release key. */
public class SentrixaTrust {
    private static final String COMMAND_PACKAGE = "com.example.sentrixa_toolkit";
    // SHA-256 of the Sentrixa Command release signing certificate
    private static final String COMMAND_CERT_SHA256 = "577af8b5e1c9ddfe4e933d49d14d542d462c714b7b3631ee8e6cff17f8f55567";

    public static boolean isTrustedCaller(Context ctx, String callingPackage) {
        if(!COMMAND_PACKAGE.equals(callingPackage))
            return false;

        try {
            PackageManager pm = ctx.getPackageManager();
            Signature[] sigs;
            if(Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                PackageInfo pi = pm.getPackageInfo(callingPackage, PackageManager.GET_SIGNING_CERTIFICATES);
                sigs = pi.signingInfo.hasMultipleSigners() ? pi.signingInfo.getApkContentsSigners() : pi.signingInfo.getSigningCertificateHistory();
            } else {
                @SuppressWarnings("deprecation")
                PackageInfo pi = pm.getPackageInfo(callingPackage, PackageManager.GET_SIGNATURES);
                @SuppressWarnings("deprecation")
                Signature[] s = pi.signatures;
                sigs = s;
            }
            if(sigs == null)
                return false;

            for(Signature sig : sigs) {
                byte[] d = MessageDigest.getInstance("SHA-256").digest(sig.toByteArray());
                StringBuilder sb = new StringBuilder();
                for(byte x : d) sb.append(String.format("%02x", x));
                if(sb.toString().equals(COMMAND_CERT_SHA256))
                    return true;
            }
        } catch(Exception e) {
            Log.w("SentrixaTrust", "signature check failed: " + e);
        }
        return false;
    }
}
