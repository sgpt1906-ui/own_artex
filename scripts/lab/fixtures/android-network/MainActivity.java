package ai.artex.lab.networkfixture;
import android.app.Activity;
import android.os.Bundle;
import android.util.Log;
import android.widget.TextView;
import java.net.URL;
import javax.net.ssl.HttpsURLConnection;
/** Owned proof: a single fixed, unauthenticated public HTTPS GET, no user data. */
public final class MainActivity extends Activity {
    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        TextView label = new TextView(this);
        label.setText("ARTEX owned network fixture: pending");
        label.setTextSize(24);
        setContentView(label);
        new Thread(() -> {
            HttpsURLConnection connection = null;
            try {
                connection = (HttpsURLConnection)new URL("https://api.github.com/zen").openConnection();
                connection.setConnectTimeout(15000); connection.setReadTimeout(15000);
                connection.setInstanceFollowRedirects(false);
                connection.setRequestProperty("User-Agent", "ARTEX-owned-fixture");
                int status = connection.getResponseCode();
                if (status != 200) throw new java.io.IOException("Fixed endpoint unavailable");
                connection.getInputStream().close();
                Log.i("ARTEX_NETWORK_FIXTURE", "NETWORK_FIXTURE_OK status=200");
                runOnUiThread(() -> label.setText("ARTEX owned network fixture: HTTPS 200"));
            } catch (Exception rejected) {
                Log.i("ARTEX_NETWORK_FIXTURE", "NETWORK_FIXTURE_UNAVAILABLE");
                runOnUiThread(() -> label.setText("ARTEX owned network fixture: unavailable"));
            } finally { if (connection != null) connection.disconnect(); }
        }).start();
    }
}
