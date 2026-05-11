import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Properties;

import javax.mail.Address;
import javax.mail.AuthenticationFailedException;
import javax.mail.Authenticator;
import javax.mail.BodyPart;
import javax.mail.Flags;
import javax.mail.Folder;
import javax.mail.Message;
import javax.mail.MessagingException;
import javax.mail.Multipart;
import javax.mail.PasswordAuthentication;
import javax.mail.Session;
import javax.mail.Store;
import javax.mail.Transport;
import javax.mail.internet.InternetAddress;
import javax.mail.internet.MimeMessage;
/**
 * IMAP (Gelen) ve SMTP (Giden) ağ işlemlerini yönetir.
 * DataService'in kimlik doğrulama ve mail çekme görevlerinin yerini alır.
 *
 * Zero Trust kuralı: Her oturum IMAP sunucusuna karşı doğrulanır.
 * Yerel cache kullanılmaz; kimlik bilgisi geçersiz olursa erişim reddedilir.
 *
 * Desteklenen sunucular: hMailServer (lokal), Docker mailserver, Postfix+Dovecot
 */
public class NetworkService {
    private static String sunucuId = "10.112.179.140";
    // =====================================================================
    //  YAPILANDIRMA — Ortamınıza göre bu değerleri değiştirin
    // =====================================================================
    private static final String  IMAP_HOST   = sunucuId;
    private static final int     IMAP_PORT   = 3143;        // SSL/TLS için 993
    private static final boolean IMAP_SSL    = false;      // 993 portunu kullanıyorsanız true

    private static final String  SMTP_HOST   = sunucuId;
    private static final int     SMTP_PORT   = 3025;        // Plain local (hMailServer) için 25
    private static final boolean SMTP_TLS    = true;       // STARTTLS için true, 25 portunda false
    // =====================================================================

    // Oturum durumu — login() sonrası doldurulur
    private String loggedInUser;
    private String loggedInPassword;
    private Store  imapStore;          // Açık IMAP bağlantısı (yeniden bağlanma için)
    private static final String SECRET_KEY = "ZTNA_GUBENLIK_ANAHTARI";

    // Veriyi Şifrele (Göndermeden önce çalışır)
    private String encryptPayload(String data) {
        if (data == null || data.isEmpty()) return data;
        byte[] txt = data.getBytes();
        byte[] key = SECRET_KEY.getBytes();
        byte[] res = new byte[txt.length];
        
        for (int i = 0; i < txt.length; i++) {
            res[i] = (byte) (txt[i] ^ key[i % key.length]); // XOR Şifreleme
        }
        return Base64.getEncoder().encodeToString(res); // Base64 ile paketle
    }

    // Veriyi Çöz (Gelen kutusuna alırken çalışır)
    private String decryptPayload(String data) {
        if (data == null || data.isEmpty()) return data;
        try {
            byte[] txt = Base64.getDecoder().decode(data); // Base64 paketini aç
            byte[] key = SECRET_KEY.getBytes();
            byte[] res = new byte[txt.length];
            
            for (int i = 0; i < txt.length; i++) {
                res[i] = (byte) (txt[i] ^ key[i % key.length]); // XOR kilidini aç
            }
            return new String(res);
        } catch (Exception e) {
            // Eğer eski şifresiz bir mail gelirse çökmemesi için orijinalini döndür
            return data; 
        }
    }

    /**
     * IMAP sunucusuna bağlanarak kimlik doğrulaması yapar (Zero Trust Auth Test).
     * Başarılı bağlantı Store'u açık tutar; fetchInbox() bunu yeniden kullanır.
     *
     * @return true  → kimlik doğrulandı, bağlantı kuruldu
     *         false → hatalı kimlik bilgisi veya sunucuya erişilemiyor
     */
    public boolean login(String username, String password) {
        try {
            Properties props = buildImapProperties();
            Session session = Session.getInstance(props);

            String protocol = IMAP_SSL ? "imaps" : "imap";
            Store store = session.getStore(protocol);
            store.connect(IMAP_HOST, IMAP_PORT, username, password);

            // Önceki açık oturumu temizle
            closeSilently(this.imapStore);

            this.imapStore        = store;
            this.loggedInUser     = username;
            this.loggedInPassword = password;

            System.out.println("[ZTNA] Kimlik doğrulandı: " + username + " @ " + IMAP_HOST);
            return true;

        } catch (AuthenticationFailedException e) {
            System.err.println("[ZTNA] Erişim reddedildi — Hatalı kimlik: " + username);
            return false;
        } catch (MessagingException e) {
            System.err.println("[ZTNA] IMAP bağlantı hatası (" + IMAP_HOST + ":" + IMAP_PORT + "): " + e.getMessage());
            return false;
        }
    }

    /**
     * IMAP INBOX klasöründen mailleri çeker ve mevcut Email modeline map eder.
     * Bağlantı kopuksa oturumu yeniden kurar (re-auth ile Zero Trust'ı tekrar uygular).
     *
     * @return Boş liste döner; hiçbir zaman null döndürmez. UI thread güvenli değil —
     *         arka plan thread'inden çağrılmalıdır.
     */
    public List<Email> fetchInbox() {
        List<Email> result = new ArrayList<>();
        if (loggedInUser == null) return result;
    
        try {
            if (imapStore == null || !imapStore.isConnected()) {
                System.out.println("[IMAP] Bağlantı kopmuş, yeniden bağlanıyor...");
                if (!login(loggedInUser, loggedInPassword)) return result;
            }
    
            Folder inbox = imapStore.getFolder("INBOX");
            inbox.open(Folder.READ_WRITE);
    
            Message[] messages = inbox.getMessages();
            System.out.println("[IMAP] " + messages.length + " mesaj bulundu.");
    
            for (Message msg : messages) {
                try {
                    String from    = parseAddress(msg.getFrom());
                    String subject = msg.getSubject() != null ? msg.getSubject() : "(Konu Yok)";
                    
                    // --- DEĞİŞEN KISIM BURASI ---
                    // Sunucudan gelen ham (şifreli) içeriği çekiyoruz
                    String rawContent = extractTextContent(msg);
                    // Kendi yazdığımız metodla şifreyi çözüyoruz
                    String decryptedContent = decryptPayload(rawContent);
    
                    // Email nesnesini çözülmüş içerikle oluşturuyoruz
                    Email email = new Email(from, loggedInUser, subject, decryptedContent);
                    // ----------------------------
    
                    if (msg.isSet(Flags.Flag.SEEN)) {
                        email.markAsRead();
                    }
                    result.add(email);
    
                } catch (Exception e) {
                    System.err.println("[IMAP] Mesaj parse hatası (atlandı): " + e.getMessage());
                }
            }
    
            inbox.close(false);
    
        } catch (MessagingException e) {
            System.err.println("[IMAP] Inbox çekme hatası: " + e.getMessage());
        }
    
        return result;
    }
    /**
     * SMTP üzerinden STARTTLS ve kimlik doğrulamalı e-posta gönderir.
     * Zero Trust kuralı: Gönderim için de kimlik bilgisi doğrulanır.
     *
     * @throws MessagingException Sunucu erişilemez, kimlik reddedildi veya format hatası.
     *                            Çağıran katman (UI) bu istisnayı kullanıcıya iletmelidir.
     */
    public void sendEmail(String to, String subject, String body) throws MessagingException {
        if (loggedInUser == null) {
            throw new MessagingException("Gönderim için aktif bir oturum gereklidir.");
        }

        Properties props = buildSmtpProperties();

        final String user = loggedInUser;
        final String pass = loggedInPassword;

        // SMTP Authenticator — sunucu AUTH komutu gönderince kimlik bilgisini verir
        Session session = Session.getInstance(props, new Authenticator() {
            @Override
            protected PasswordAuthentication getPasswordAuthentication() {
                return new PasswordAuthentication(user, pass);
            }
        });

        MimeMessage message = new MimeMessage(session);
        message.setFrom(new InternetAddress(loggedInUser));
        message.addRecipient(Message.RecipientType.TO, new InternetAddress(to));
        message.setSubject(subject, "UTF-8");
        
        // --- DEĞİŞEN KISIM BURASI ---
        String encryptedBody = encryptPayload(body);
        System.out.println("[GÜVENLİK KONTROLÜ] Ağa çıkan şifreli veri: " + encryptedBody); // BUNU EKLE
        message.setText(encryptedBody, "UTF-8");
        // ----------------------------

        Transport.send(message);
        System.out.println("[SMTP] Gönderildi: " + loggedInUser + " → " + to +
                           " [" + SMTP_HOST + ":" + SMTP_PORT + "]");
    }

    /**
     * IMAP oturumunu kapatır.
     * Logout butonu ve uygulama kapanışında (Application.stop()) çağrılmalıdır.
     */
    public void logout() {
        closeSilently(imapStore);
        loggedInUser     = null;
        loggedInPassword = null;
        imapStore        = null;
        System.out.println("[ZTNA] Oturum sonlandırıldı.");
    }

    /** Giriş yapmış kullanıcı adını döndürür. currentUser oluşturmak için kullanılır. */
    public String getLoggedInUser() {
        return loggedInUser;
    }

    // =========================================================================
    //  ÖZEL YARDIMCI METODLAR
    // =========================================================================

    private Properties buildImapProperties() {
        Properties props = new Properties();
        String prefix = IMAP_SSL ? "mail.imaps" : "mail.imap";
        props.setProperty("mail.store.protocol",       IMAP_SSL ? "imaps" : "imap");
        props.setProperty(prefix + ".host",            IMAP_HOST);
        props.setProperty(prefix + ".port",            String.valueOf(IMAP_PORT));
        props.setProperty(prefix + ".connectiontimeout", "6000"); // 6 sn — sunucu kapalıysa donmayı önler
        props.setProperty(prefix + ".timeout",           "6000");
        if (IMAP_SSL) {
            props.setProperty("mail.imaps.ssl.enable", "true");
        }
        return props;
    }

    private Properties buildSmtpProperties() {
        Properties props = new Properties();
        props.setProperty("mail.smtp.host",              SMTP_HOST);
        props.setProperty("mail.smtp.port",              String.valueOf(SMTP_PORT));
        props.setProperty("mail.smtp.auth",              "true");
        props.setProperty("mail.smtp.connectiontimeout", "6000");
        props.setProperty("mail.smtp.timeout",           "6000");
        if (SMTP_TLS) {
            props.setProperty("mail.smtp.starttls.enable",   "true");
            // Sunucu STARTTLS desteklemiyorsa yine de düşmeden devam et (plain auth)
            props.setProperty("mail.smtp.starttls.required", "false");
        }
        return props;
    }

    /**
     * javax.mail Message nesnesinden düz metin içeriği çıkarır.
     * text/plain önceliklidir; yoksa text/html'den etiketler temizlenerek alınır.
     * Multipart mesajlar (ekli mailler) yinelemeli olarak taranır.
     */
    private String extractTextContent(Message message) {
        try {
            Object content = message.getContent();
            if (content instanceof String) {
                return (String) content;
            } else if (content instanceof Multipart) {
                return parseMultipart((Multipart) content);
            }
        } catch (Exception e) {
            System.err.println("[IMAP] İçerik okuma hatası: " + e.getMessage());
        }
        return "(İçerik okunamadı)";
    }

    private String parseMultipart(Multipart multipart) {
        StringBuilder plainText = new StringBuilder();
        StringBuilder htmlFallback = new StringBuilder();
        try {
            for (int i = 0; i < multipart.getCount(); i++) {
                BodyPart part = multipart.getBodyPart(i);
                if (part.isMimeType("text/plain")) {
                    plainText.append(part.getContent());
                } else if (part.isMimeType("text/html")) {
                    // Basit HTML → metin dönüşümü (etiketleri siler)
                    htmlFallback.append(
                        part.getContent().toString().replaceAll("<[^>]+>", " ").trim()
                    );
                } else if (part.getContent() instanceof Multipart) {
                    // İç içe multipart (ör. mixed + alternative)
                    plainText.append(parseMultipart((Multipart) part.getContent()));
                }
            }
        } catch (Exception e) {
            System.err.println("[IMAP] Multipart parse hatası: " + e.getMessage());
        }
        return plainText.length() > 0 ? plainText.toString() : htmlFallback.toString();
    }

    private String parseAddress(Address[] addresses) {
        if (addresses == null || addresses.length == 0) return "Bilinmiyor";
        try {
            InternetAddress addr = (InternetAddress) addresses[0];
            // Kişisel ad varsa göster, yoksa ham adresi kullan
            String personal = addr.getPersonal();
            return (personal != null && !personal.isEmpty())
                    ? personal + " <" + addr.getAddress() + ">"
                    : addr.getAddress();
        } catch (Exception e) {
            return addresses[0].toString();
        }
    }

    private void closeSilently(Store store) {
        if (store != null && store.isConnected()) {
            try { store.close(); } catch (MessagingException ignored) {}
        }
    }
}