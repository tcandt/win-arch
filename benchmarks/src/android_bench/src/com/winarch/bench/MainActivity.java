package com.winarch.bench;

import android.app.Activity;
import android.os.Bundle;
import android.widget.TextView;

public class MainActivity extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        int tag = TokenChecker.computeTag(42, 7);
        TextView tv = new TextView(this);
        tv.setText("WINARCH_ANDROID_TAG=" + tag);
        setContentView(tv);
    }
}
