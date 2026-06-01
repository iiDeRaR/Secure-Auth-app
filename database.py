import pyodbc
import os
from dotenv import load_dotenv

load_dotenv()

def get_db():
    # Establishes connection to the relational database 
    conn = pyodbc.connect(os.getenv("DB_CONNECTION_STRING"))
    return conn