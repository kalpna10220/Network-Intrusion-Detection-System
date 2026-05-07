"""
Configuration settings for the Intrusion Detection System.
"""

# Network interface configuration
INTERFACE = "WiFi"

# Logging configuration
LOG_FILE = "ids_logs.log"
LOG_FORMAT = "%(asctime)s - %(levelname)s - %(message)s"
LOG_LEVEL = "INFO"

# Email alert configuration
ALERT_EMAIL = "thegame840046@gmail.com"
SMTP_SERVER = "smtp.gmail.com"
SMTP_PORT = 587
SMTP_USERNAME = "newton.jiit@gmail.com"
SMTP_PASSWORD = "owcgthqncchjdjlw"

# Detection thresholds
THRESHOLD_DOS = (
    500  # Number of packets to trigger DoS alert (increased to reduce false positives)
)
TIME_WINDOW = (
    30  # Time window in seconds for DoS detection (increased for better accuracy)
)

# Whitelist for trusted IPs (add your trusted devices/servers here)
TRUSTED_IPS = [
    "192.168.1.1",  # Example: Default gateway
    # Add more trusted IPs here
]

# Common ports for legitimate services (to reduce false positives)
COMMON_PORTS = {
    20,
    21,  # FTP
    22,  # SSH
    23,  # Telnet
    25,
    587,  # SMTP
    53,  # DNS
    80,
    443,  # HTTP/HTTPS
    110,
    995,  # POP3
    143,
    993,  # IMAP
    389,
    636,  # LDAP
    3306,  # MySQL
    5432,  # PostgreSQL
    8080,
    8443,  # Alternative HTTP/HTTPS
}
