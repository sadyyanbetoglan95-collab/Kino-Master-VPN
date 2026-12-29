package kittoku.osc.activity

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.view.Gravity
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import androidx.preference.PreferenceManager
import kittoku.osc.preference.OscPrefKey
import kittoku.osc.preference.accessor.setIntPrefValue
import kittoku.osc.preference.accessor.setStringPrefValue
import kittoku.osc.service.ACTION_VPN_CONNECT
import kittoku.osc.service.ACTION_VPN_DISCONNECT
import kittoku.osc.service.SstpVpnService
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import kotlin.concurrent.thread

private data class Server(val host: String, val port: Int, val score: Long, val country: String)

class OneTapActivity : Activity() {
    private lateinit var button: Button
    private lateinit var status: TextView
    @Volatile private var busy = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        button = Button(this).apply { textSize = 28f }
        status = TextView(this).apply {
            textSize = 18f
            gravity = Gravity.CENTER
            setPadding(32, 48, 32, 0)
        }
        setContentView(LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            addView(button, LinearLayout.LayoutParams(600, 600))
            addView(status)
        })

        button.setOnClickListener {
            if (isVpnUp()) {
                send(ACTION_VPN_DISCONNECT)
                show("Öçürildi", "BIRIK")
            } else {
                val ask = VpnService.prepare(this)
                if (ask != null) startActivityForResult(ask, 1) else connect()
            }
        }

        if (Build.VERSION.SDK_INT >= 33) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 2)
        }
    }

    override fun onResume() {
        super.onResume()
        if (!busy) {
            if (isVpnUp()) show("VPN işleýär", "ÖÇÜR") else show("Taýýar", "BIRIK")
        }
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        if (requestCode == 1 && resultCode == RESULT_OK) connect()
    }

    private fun show(text: String, label: String) = runOnUiThread {
        status.text = text
        button.text = label
        button.isEnabled = !busy
    }

    private fun isVpnUp(): Boolean {
        val manager = getSystemService(ConnectivityManager::class.java)
        return manager.getNetworkCapabilities(manager.activeNetwork)
            ?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
    }

    private fun send(action: String) {
        val intent = Intent(this, SstpVpnService::class.java).setAction(action)
        if (action == ACTION_VPN_CONNECT && Build.VERSION.SDK_INT >= 26) {
            startForegroundService(intent)
        } else {
            startService(intent)
        }
    }

    private fun connect() {
        busy = true
        show("Serwerler gözlenýär...", "...")

        thread {
            var message = "Birikip bolmady. Gaýtadan synanyşyň."
            try {
                val pool = Executors.newFixedThreadPool(10)
                val best = pool.invokeAll(fetchServers().take(40).map { s ->
                    Callable { probe(s)?.let { time -> s to time } }
                }).mapNotNull { it.get() }.sortedBy { it.second }.map { it.first }
                pool.shutdown()

                val prefs = PreferenceManager.getDefaultSharedPreferences(this)
                for (server in best.take(5)) {
                    show("Synalýar: ${server.country}", "...")
                    setStringPrefValue(server.host, OscPrefKey.HOME_HOSTNAME, prefs)
                    setStringPrefValue("vpn", OscPrefKey.HOME_USERNAME, prefs)
                    setStringPrefValue("vpn", OscPrefKey.HOME_PASSWORD, prefs)
                    setIntPrefValue(server.port, OscPrefKey.SSL_PORT, prefs)
                    send(ACTION_VPN_CONNECT)

                    var waited = 0
                    while (!isVpnUp() && waited < 15) {
                        Thread.sleep(1000)
                        waited++
                    }
                    if (isVpnUp()) {
                        message = "VPN işleýär: ${server.country}"
                        break
                    }
                    send(ACTION_VPN_DISCONNECT)
                    Thread.sleep(2000)
                }
            } catch (e: Exception) {
                message = "Ýalňyşlyk: ${e.message}"
            }
            busy = false
            show(message, if (isVpnUp()) "ÖÇÜR" else "BIRIK")
        }
    }

    private fun fetchServers(): List<Server> {
        val connection = URL("https://www.vpngate.net/api/iphone/").openConnection()
        connection.connectTimeout = 15000
        connection.readTimeout = 30000

        return connection.getInputStream().bufferedReader().readLines().mapNotNull { line ->
            val f = line.split(",")
            if (f.size < 15 || line.startsWith("#")) return@mapNotNull null
            val config = try {
                String(android.util.Base64.decode(f[14], android.util.Base64.DEFAULT))
            } catch (e: IllegalArgumentException) {
                return@mapNotNull null
            }
            val tcp = Regex("(?m)^proto tcp").containsMatchIn(config)
            val port = Regex("(?m)^remote \\S+ (\\d+)").find(config)?.groupValues?.get(1)?.toInt()
            Server("${f[0]}.opengw.net", if (tcp && port != null) port else 443,
                f[2].toLongOrNull() ?: 0L, f[5])
        }.sortedByDescending { it.score }
    }

    // Returns the response time in ms if the server really answers SSTP, else null
    private fun probe(server: Server): Long? = try {
        val start = System.currentTimeMillis()
        val raw = Socket()
        raw.connect(InetSocketAddress(server.host, server.port), 4000)
        raw.soTimeout = 4000
        (SSLSocketFactory.getDefault() as SSLSocketFactory)
            .createSocket(raw, server.host, server.port, true).use { socket ->
                val ssl = socket as SSLSocket
                ssl.startHandshake()
                check(HttpsURLConnection.getDefaultHostnameVerifier().verify(server.host, ssl.session))
                ssl.outputStream.write(("SSTP_DUPLEX_POST /sra_{BA195980-CD49-458b-9E23-C84EE0ADCD75}/ HTTP/1.1\r\n" +
                    "Host: ${server.host}\r\nContent-Length: 18446744073709551615\r\n" +
                    "SSTPCORRELATIONID: {00000000-0000-0000-0000-000000000000}\r\n\r\n").toByteArray())
                check(ssl.inputStream.bufferedReader().readLine().contains("200"))
                System.currentTimeMillis() - start
            }
    } catch (e: Exception) {
        null
    }
}
