from flask import Blueprint, jsonify, request
import sqlite3
from src.utils.constants import DB_PATH

api_bp = Blueprint('api', __name__)

def get_db_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

@api_bp.route('/stats/realtime')
def realtime_stats():
    # Return data for charts (last 10 minutes or last 50 entries)
    conn = get_db_connection()
    
    # Example: Attacks over time
    attacks = conn.execute('''
        SELECT timestamp, syn_count, ack_count 
        FROM attacks 
        ORDER BY timestamp DESC LIMIT 50
    ''').fetchall()
    
    conn.close()
    
    data = {
        "labels": [row['timestamp'] for row in attacks][::-1],
        "syn_counts": [row['syn_count'] for row in attacks][::-1],
        "ack_counts": [row['ack_count'] for row in attacks][::-1]
    }
    
    return jsonify(data)

@api_bp.route('/attacks/latest')
def latest_attacks():
    conn = get_db_connection()
    attacks = conn.execute('SELECT * FROM attacks ORDER BY timestamp DESC LIMIT 5').fetchall()
    conn.close()
    return jsonify([dict(row) for row in attacks])
