import os
import sqlite3
import logging

DB_FILE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'nexusshield.db')
SCHEMA_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'schema.sql')

# MySQL Config Template (Toggle to True if configuring MySQL)
USE_MYSQL = False
MYSQL_CONFIG = {
    'host': 'localhost',
    'user': 'root',
    'password': 'password',
    'database': 'nexusshield'
}

def get_db_connection():
    """
    Returns a database connection. Falls back to SQLite if MySQL config is disabled
    or fails to connect.
    """
    if USE_MYSQL:
        try:
            import mysql.connector
            conn = mysql.connector.connect(**MYSQL_CONFIG)
            return conn
        except ImportError:
            logging.warning("mysql-connector-python not installed. Falling back to SQLite.")
        except Exception as e:
            logging.warning(f"Failed to connect to MySQL: {e}. Falling back to SQLite.")
            
    # SQLite default
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row  # Access columns by name
    return conn

def init_db():
    """
    Initializes the database by running the schema.sql file if running SQLite
    and tables don't exist.
    """
    conn = get_db_connection()
    try:
        if not USE_MYSQL:
            with open(SCHEMA_FILE, 'r') as f:
                conn.executescript(f.read())
            conn.commit()
            logging.info("SQLite database initialized successfully.")
        else:
            # Simple MySQL init logic
            cursor = conn.cursor()
            with open(SCHEMA_FILE, 'r') as f:
                schema_queries = f.read().split(';')
                for query in schema_queries:
                    if query.strip():
                        cursor.execute(query)
            conn.commit()
            cursor.close()
            logging.info("MySQL database initialized successfully.")
    except Exception as e:
        logging.error(f"Error initializing database: {e}")
    finally:
        conn.close()

if __name__ == '__main__':
    logging.basicConfig(level=logging.INFO)
    init_db()
