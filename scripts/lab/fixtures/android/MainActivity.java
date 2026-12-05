package ai.artex.lab.fixture;

import android.app.Activity;
import android.os.Bundle;
import android.util.Log;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

/** Offline fixture. No downloads, native code, account access or permissions. */
public final class MainActivity extends Activity {
    private int counter = 0;

    @Override
    public void onCreate(Bundle state) {
        super.onCreate(state);
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setPadding(50, 100, 50, 50);
        TextView value = new TextView(this);
        value.setText("Counter: 0");
        value.setTextSize(24);
        Button advance = new Button(this);
        advance.setText("Advance fixture");
        advance.setOnClickListener(view -> {
            counter++;
            value.setText("Counter: " + counter);
            Log.i("ARTEX_FIXTURE", "counter=" + counter);
        });
        layout.addView(value);
        layout.addView(advance);
        setContentView(layout);
        Log.i("ARTEX_FIXTURE", "ready");
    }
}
