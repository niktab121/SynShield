import smtplib
import logging
from datetime import datetime
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart

class Notifier:
    def __init__(self, config):
        self.config = config
        self.logger = logging.getLogger(__name__)

    def send_email(self, subject, html_body):
        """Send an alert email with HTML content."""
        email_cfg = self.config.get("email", {})
        if not email_cfg.get("enabled", False):
            return

        sender_email = email_cfg.get("from")
        receiver_email = email_cfg.get("to")
        password = email_cfg.get("password", "")
        smtp_server = email_cfg.get("smtp_server")
        smtp_port = email_cfg.get("smtp_port")

        message = MIMEMultipart("alternative")
        message["From"] = f"SynShield SIEM <{sender_email}>"
        message["To"] = ", ".join(receiver_email)
        message["Subject"] = subject
        message.attach(MIMEText(html_body, "html"))

        try:
            self._try_send(smtp_server, smtp_port, sender_email, password, receiver_email, message)
            self.logger.info(f"Email notification sent to {receiver_email}")
        except Exception as e:
            self.logger.warning(f"Failed to send email (check config/credentials): {e}")

    def _try_send(self, smtp_server, smtp_port, sender, password, recipients, message):
        """Essaie STARTTLS (587) puis SSL (465) en fallback."""
        try:
            server = smtplib.SMTP(smtp_server, smtp_port, timeout=15)
            server.ehlo()
            server.starttls()
            server.ehlo()
            server.login(sender, password)
            server.sendmail(sender, recipients, message.as_string())
            server.quit()
        except Exception:
            # Fallback : SSL direct sur port 465
            server = smtplib.SMTP_SSL(smtp_server, 465, timeout=15)
            server.ehlo()
            server.login(sender, password)
            server.sendmail(sender, recipients, message.as_string())
            server.quit()

    def send_alert(self, attack_data):
        subject = f"[SynShield] Alerte — SYN Flood depuis {attack_data['attacker_ip']}"

        ts = attack_data.get("timestamp", datetime.now())
        ts_str = ts.strftime("%d/%m/%Y à %H:%M:%S") if hasattr(ts, "strftime") else str(ts)
        ratio = attack_data.get("syn_ack_ratio", 0)
        ratio_str = f"{ratio:.2f}" if isinstance(ratio, float) else str(ratio)
        service = attack_data.get("service_name", "Unknown")

        html_body = f"""<!DOCTYPE html>
<html lang="fr">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
</head>
<body style="margin:0;padding:0;background-color:#f0f4f8;font-family:Arial,sans-serif;">

  <!-- Wrapper -->
  <table width="100%" cellpadding="0" cellspacing="0" border="0" style="background-color:#f0f4f8;padding:40px 20px;">
    <tr>
      <td align="center">

        <!-- Container -->
        <table width="600" cellpadding="0" cellspacing="0" border="0" style="width:600px;max-width:600px;background-color:#ffffff;border-radius:10px;border:1px solid #dce3ea;">

          <!-- ===== HEADER ===== -->
          <tr>
            <td style="background-color:#2b8be0;border-radius:10px 10px 0 0;padding:28px 40px;">
              <table width="100%" cellpadding="0" cellspacing="0" border="0">
                <tr>
                  <!-- Logo / Brand -->
                  <td>
                    <span style="color:#ffffff;font-size:18px;font-weight:700;font-family:Arial,sans-serif;">&#x1F6E1; SynShield</span>
                    <p style="color:#cce4f7;font-size:11px;font-family:Arial,sans-serif;margin:2px 0 0 0;letter-spacing:1px;">SECURITY INFORMATION &amp; EVENT MANAGEMENT</p>
                  </td>
                  <!-- Badge -->
                  <td align="right">
                    <table cellpadding="0" cellspacing="0" border="0">
                      <tr>
                        <td style="background-color:#ffffff;border-radius:4px;padding:5px 12px;">
                          <span style="color:#c0392b;font-size:11px;font-weight:700;font-family:Arial,sans-serif;">&#x26A0;&#xFE0F; CRITIQUE</span>
                        </td>
                      </tr>
                    </table>
                  </td>
                </tr>
              </table>
            </td>
          </tr>

          <!-- ===== TITLE BAND ===== -->
          <tr>
            <td style="background-color:#f7fafd;border-bottom:1px solid #dce3ea;padding:20px 40px;">
              <p style="color:#1a2e45;font-size:18px;font-weight:700;font-family:Arial,sans-serif;margin:0 0 4px 0;">SYN Flood D&#233;tect&#233;</p>
              <p style="color:#7a8fa6;font-size:13px;font-family:Arial,sans-serif;margin:0;">D&#233;tect&#233; le {ts_str}</p>
            </td>
          </tr>

          <!-- ===== BODY ===== -->
          <tr>
            <td style="padding:32px 40px;">

              <!-- Intro -->
              <p style="color:#4a5568;font-size:14px;font-family:Arial,sans-serif;margin:0 0 28px 0;line-height:1.6;">
                Une attaque SYN Flood a &#233;t&#233; <strong style="color:#1a2e45;">d&#233;tect&#233;e et bloqu&#233;e automatiquement</strong>.
                Les d&#233;tails de l'incident sont disponibles ci-dessous.
              </p>

              <!-- Section label -->
              <p style="color:#2b8be0;font-size:11px;font-weight:700;font-family:Arial,sans-serif;margin:0 0 10px 0;letter-spacing:1px;">D&#201;TAILS DE L'ATTAQUE</p>

              <!-- Details table -->
              <table width="100%" cellpadding="0" cellspacing="0" border="0" style="border:1px solid #dce3ea;border-radius:6px;margin-bottom:24px;">

                <!-- Row 1 -->
                <tr>
                  <td width="45%" style="padding:12px 18px;background-color:#f7fafd;border-bottom:1px solid #dce3ea;border-right:1px solid #dce3ea;">
                    <span style="color:#7a8fa6;font-size:12px;font-family:Arial,sans-serif;font-weight:700;">ADRESSE ATTAQUANTE</span>
                  </td>
                  <td style="padding:12px 18px;background-color:#ffffff;border-bottom:1px solid #dce3ea;">
                    <span style="color:#c0392b;font-family:monospace,Courier,monospace;font-size:13px;font-weight:700;">{attack_data['attacker_ip']}</span>
                  </td>
                </tr>

                <!-- Row 2 -->
                <tr>
                  <td style="padding:12px 18px;background-color:#f7fafd;border-bottom:1px solid #dce3ea;border-right:1px solid #dce3ea;">
                    <span style="color:#7a8fa6;font-size:12px;font-family:Arial,sans-serif;font-weight:700;">CIBLE</span>
                  </td>
                  <td style="padding:12px 18px;background-color:#ffffff;border-bottom:1px solid #dce3ea;">
                    <span style="color:#1a2e45;font-family:monospace,Courier,monospace;font-size:13px;">{attack_data['victim_ip']}:{attack_data['victim_port']}</span>
                    <span style="color:#7a8fa6;font-size:12px;font-family:Arial,sans-serif;"> {service}</span>
                  </td>
                </tr>

                <!-- Row 3 -->
                <tr>
                  <td style="padding:12px 18px;background-color:#f7fafd;border-bottom:1px solid #dce3ea;border-right:1px solid #dce3ea;">
                    <span style="color:#7a8fa6;font-size:12px;font-family:Arial,sans-serif;font-weight:700;">VOLUME SYN</span>
                  </td>
                  <td style="padding:12px 18px;background-color:#ffffff;border-bottom:1px solid #dce3ea;">
                    <span style="color:#1a2e45;font-size:13px;font-family:Arial,sans-serif;font-weight:700;">{attack_data['syn_count']} paquets / 10s</span>
                  </td>
                </tr>

                <!-- Row 4 -->
                <tr>
                  <td style="padding:12px 18px;background-color:#f7fafd;border-right:1px solid #dce3ea;">
                    <span style="color:#7a8fa6;font-size:12px;font-family:Arial,sans-serif;font-weight:700;">RATIO SYN/ACK</span>
                  </td>
                  <td style="padding:12px 18px;background-color:#ffffff;">
                    <span style="color:#1a2e45;font-size:13px;font-family:Arial,sans-serif;font-weight:700;">{ratio_str}</span>
                  </td>
                </tr>

              </table>

              <!-- Section label -->
              <p style="color:#2b8be0;font-size:11px;font-weight:700;font-family:Arial,sans-serif;margin:0 0 10px 0;letter-spacing:1px;">ACTION EFFECTU&#201;E</p>

              <!-- Action block -->
              <table width="100%" cellpadding="0" cellspacing="0" border="0" style="border:1px solid #b7ddb0;border-radius:6px;background-color:#f6fbf4;margin-bottom:32px;">
                <tr>
                  <td style="padding:16px 18px;">
                    <table cellpadding="0" cellspacing="0" border="0">
                      <tr>
                        <td style="padding-right:10px;vertical-align:top;">
                          <span style="color:#27ae60;font-size:16px;">&#x2713;</span>
                        </td>
                        <td>
                          <p style="color:#2d6a4f;font-size:13px;font-family:Arial,sans-serif;margin:0;line-height:1.6;">
                            L'adresse IP
                            <span style="font-family:monospace,Courier,monospace;font-weight:700;">{attack_data['attacker_ip']}</span>
                            a &#233;t&#233; bloqu&#233;e via <strong>iptables</strong> (r&#232;gles INPUT &amp; FORWARD).
                          </p>
                        </td>
                      </tr>
                    </table>
                  </td>
                </tr>
              </table>


            </td>
          </tr>

          <!-- ===== FOOTER ===== -->
          <tr>
            <td style="background-color:#f7fafd;border-top:1px solid #dce3ea;border-radius:0 0 10px 10px;padding:18px 40px;">
              <table width="100%" cellpadding="0" cellspacing="0" border="0">
                <tr>
                  <td>
                    <span style="color:#aab4bf;font-size:11px;font-family:Arial,sans-serif;">SynShield SIEM &mdash; Syst&#232;me de D&#233;tection d'Intrusion</span>
                  </td>
                  <td align="right">
                    <span style="color:#aab4bf;font-size:11px;font-family:Arial,sans-serif;">&copy; 2026</span>
                  </td>
                </tr>
              </table>
            </td>
          </tr>

        </table>

      </td>
    </tr>
  </table>

</body>
</html>"""

        self.send_email(subject, html_body)