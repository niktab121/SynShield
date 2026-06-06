import sqlite3
import os
import logging
from datetime import datetime
from src.utils.constants import DB_PATH

class DatabaseManager:
    def __init__(self, db_path=None):
        self.db_path = db_path or DB_PATH
        self.logger = logging.getLogger(__name__)
        self._ensure_directory()
        self.init_db()

    def _ensure_directory(self):
        """Ensure the directory for the database exists."""
        directory = os.path.dirname(self.db_path)
        if not os.path.exists(directory):
            os.makedirs(directory)

    def get_connection(self):
        """Create a database connection."""
        try:
            conn = sqlite3.connect(self.db_path)
            conn.row_factory = sqlite3.Row  # Return rows as dictionaries
            return conn
        except sqlite3.Error as e:
            self.logger.error(f"Error connecting to database: {e}")
            return None

    def init_db(self):
        """Initialize the database schema."""
        conn = self.get_connection()
        if not conn:
            return

        try:
            cursor = conn.cursor()
            
            # Table attacks
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS attacks (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    attacker_ip VARCHAR(45) NOT NULL,
                    victim_ip VARCHAR(45) NOT NULL,
                    victim_port INTEGER NOT NULL,
                    syn_count INTEGER NOT NULL,
                    ack_count INTEGER NOT NULL,
                    syn_ack_ratio FLOAT NOT NULL,
                    timestamp DATETIME NOT NULL,
                    status VARCHAR(20) NOT NULL,
                    detection_time FLOAT,
                    mitigation_time FLOAT,
                    service_name VARCHAR(50)
                )
            ''')

            # Table blocked_ips
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS blocked_ips (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ip_address VARCHAR(45) NOT NULL,
                    blocked_at DATETIME NOT NULL,
                    unblock_at DATETIME,
                    status VARCHAR(20) NOT NULL,
                    attack_id INTEGER,
                    FOREIGN KEY (attack_id) REFERENCES attacks(id)
                )
            ''')

            # Table alert_logs
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS alert_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    level VARCHAR(20) NOT NULL,
                    message TEXT NOT NULL,
                    timestamp DATETIME NOT NULL,
                    attack_id INTEGER,
                    FOREIGN KEY (attack_id) REFERENCES attacks(id)
                )
            ''')

            # Table users
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username VARCHAR(50) UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    created_at DATETIME NOT NULL
                )
            ''')

            # Table devices (Inventaire des hôtes)
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS devices (
                    ip_address VARCHAR(45) PRIMARY KEY,
                    mac_address VARCHAR(17),
                    last_seen DATETIME,
                    hostname VARCHAR(100)
                )
            ''')

            conn.commit()
            self.logger.info("Database initialized successfully.")
        except sqlite3.Error as e:
            self.logger.error(f"Error initializing database: {e}")
        finally:
            conn.close()

    def log_attack(self, attack_data):
        """Log a new attack."""
        conn = self.get_connection()
        if not conn:
            return None

        try:
            cursor = conn.cursor()
            cursor.execute('''
                INSERT INTO attacks (
                    attacker_ip, victim_ip, victim_port,
                    syn_count, ack_count, syn_ack_ratio,
                    timestamp, status, detection_time,
                    mitigation_time, service_name
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                attack_data['attacker_ip'],
                attack_data['victim_ip'],
                attack_data['victim_port'],
                attack_data['syn_count'],
                attack_data['ack_count'],
                attack_data['syn_ack_ratio'],
                datetime.now(),
                attack_data['status'],
                attack_data.get('detection_time', 0.0),
                attack_data.get('mitigation_time', 0.0),
                attack_data.get('service_name', 'Unknown')
            ))
            conn.commit()
            return cursor.lastrowid
        except sqlite3.Error as e:
            self.logger.error(f"Error logging attack: {e}")
            return None
        finally:
            conn.close()

    def block_ip(self, ip_address, attack_id, duration=3600):
        """Log a blocked IP."""
        conn = self.get_connection()
        if not conn:
            return

        try:
            blocked_at = datetime.now()
            # Calculate unblock time based on duration (seconds)
            # For simplicity using blocked_at + duration in code logic usually, 
            # but here we store it.
            # Assuming duration is passed or calculated before call, 
            # but let's handle it here if needed.
            # For now, let's assume the caller handles the timestamp logic 
            # or we do a simple add.
            from datetime import timedelta
            unblock_at = blocked_at + timedelta(seconds=duration)

            cursor = conn.cursor()
            cursor.execute('''
                INSERT INTO blocked_ips (
                    ip_address, blocked_at, unblock_at,
                    status, attack_id
                ) VALUES (?, ?, ?, ?, ?)
            ''', (
                ip_address,
                blocked_at,
                unblock_at,
                'ACTIVE',
                attack_id
            ))
            conn.commit()
            return cursor.lastrowid
        except sqlite3.Error as e:
            self.logger.error(f"Error blocking IP: {e}")
        finally:
            conn.close()

    def get_active_blocked_ips(self):
        """Retourne l'ensemble des IPs actuellement bloquées (status ACTIVE)."""
        conn = self.get_connection()
        if not conn:
            return set()
        try:
            rows = conn.execute(
                "SELECT ip_address FROM blocked_ips WHERE status = 'ACTIVE'"
            ).fetchall()
            return {row['ip_address'] for row in rows}
        except sqlite3.Error as e:
            self.logger.error(f"Error fetching active blocked IPs: {e}")
            return set()
        finally:
            conn.close()

    def is_ip_blocked(self, ip_address):
        """Return True if the IP has an ACTIVE block in the database."""
        conn = self.get_connection()
        if not conn:
            return False
        try:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT 1 FROM blocked_ips WHERE ip_address = ? AND status = 'ACTIVE' LIMIT 1",
                (ip_address,)
            )
            return cursor.fetchone() is not None
        except sqlite3.Error as e:
            self.logger.error(f"Error checking blocked IP: {e}")
            return False
        finally:
            conn.close()

    def log_alert(self, level, message, attack_id=None):
        """Log an alert."""
        conn = self.get_connection()
        if not conn:
            return

        try:
            cursor = conn.cursor()
            cursor.execute('''
                INSERT INTO alert_logs (
                    level, message, timestamp, attack_id
                ) VALUES (?, ?, ?, ?)
            ''', (
                level,
                message,
                datetime.now(),
                attack_id
            ))
            conn.commit()
        except sqlite3.Error as e:
            self.logger.error(f"Error logging alert: {e}")
        finally:
            conn.close()
