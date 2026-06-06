import os
import sys
from flask import Flask

# Add project root to path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.utils.helpers import load_config, get_default_interface
from src.utils.constants import DEFAULT_CONFIG_FILE
from src.modules.database import DatabaseManager
from dashboard.extensions import login_manager, bcrypt

def create_app(config_path=None):
    app = Flask(__name__)
    
    app.config['SECRET_KEY'] = 'synshield-default-key'  # overridden below from config
    
    bcrypt.init_app(app)
    login_manager.init_app(app)
    login_manager.login_view = 'dashboard.login'
    login_manager.login_message_category = 'info'

    conf_path = config_path or DEFAULT_CONFIG_FILE
    try:
        app_config = load_config(conf_path)
        detected_iface = get_default_interface()
        app_config["detection"]["interface"] = detected_iface
        dashboard_conf = app_config.get("dashboard", {})
        if dashboard_conf.get("secret_key"):
            app.config['SECRET_KEY'] = dashboard_conf["secret_key"]
        app.config.update(dashboard_conf)
        app.config['SIEM_CONFIG'] = app_config
        db = DatabaseManager(app_config["database"]["path"])
        db.init_db()
    except Exception as e:
        print(f"Error loading config: {e}")

    from dashboard.routes import dashboard_bp
    from dashboard.api import api_bp
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(api_bp, url_prefix='/api')

    return app

if __name__ == '__main__':
    app = create_app()
    app.run(host=app.config.get("host", "0.0.0.0"),
            port=app.config.get("port", 5000),
            debug=True)
