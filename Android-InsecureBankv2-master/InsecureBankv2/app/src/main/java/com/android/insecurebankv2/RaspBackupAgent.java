package com.android.insecurebankv2;

import android.app.backup.BackupAgent;
import android.app.backup.BackupDataInput;
import android.app.backup.BackupDataOutput;
import android.os.ParcelFileDescriptor;

import java.io.IOException;

/**
 * AS-06 tripwire: the manifest declares allowBackup="true", so an attacker can
 * ask the system to back up the app's private data (adb shell bmgr backupnow).
 * The agent is invoked even though the app never exposes its files directly,
 * which lets IntelliRASP record the attempt on-device.
 */
public class RaspBackupAgent extends BackupAgent {

    @Override
    public void onBackup(ParcelFileDescriptor oldState, BackupDataOutput data,
                         ParcelFileDescriptor newState) throws IOException {
        report("backup requested");
    }

    @Override
    public void onRestore(BackupDataInput data, int appVersionCode,
                          ParcelFileDescriptor newState) throws IOException {
        report("restore requested");
    }

    private void report(String reason) {
        try {
            RaspResponse.init(getApplicationContext());
            com.intellirasp.detector.BehaviorRuleEngine.init(getApplicationContext());
            RaspResponse.respond("alert", "RULE", "AS06-BACKUP", reason);
        } catch (Exception ignored) {
        }
    }
}
