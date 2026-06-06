import os

# Paths
BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
# Fichier de configuration racine utilisé par l'installation locale.
CONFIG_FILE = os.path.join(BASE_DIR, "config.json")
# Configuration par défaut versionnée, à surcharger en local avant déploiement.
DEFAULT_CONFIG_FILE = os.path.join(BASE_DIR, "config", "config.default.json")
# Base SQLite locale recréée par les scripts d'installation et de maintenance.
DB_PATH = os.path.join(BASE_DIR, "data", "siem.db")
LOG_DIR = os.path.join(BASE_DIR, "logs")

# Database Statuses
STATUS_DETECTED = "DETECTED"
STATUS_BLOCKED = "BLOCKED"
STATUS_MITIGATED = "MITIGATED"
STATUS_ACTIVE = "ACTIVE"
STATUS_UNBLOCKED = "UNBLOCKED"

# Alert Levels
LEVEL_INFO = "INFO"
LEVEL_WARNING = "WARNING"
LEVEL_CRITICAL = "CRITICAL"

# Mitigation
BLOCK_TYPE_DROP = "DROP"
BLOCK_TYPE_REJECT = "REJECT"

# Services
SERVICE_HTTP = "HTTP"
SERVICE_SSH = "SSH"
SERVICE_MYSQL = "MySQL"
SERVICE_OTHER = "Other"
