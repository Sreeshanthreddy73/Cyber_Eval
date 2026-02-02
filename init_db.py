"""
Database Initialization Script
Creates all necessary tables for the Secure Event Registration System
"""

import sqlite3
import os

def init_database():
    """Initialize the database with all required tables"""
    
    # Remove existing database if it exists
    if os.path.exists('database.db'):
        os.remove('database.db')
    
    conn = sqlite3.connect('database.db')
    cursor = conn.cursor()
    
    # Users table with role-based access control and organization
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            salt TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('Admin', 'Organizer', 'Attendee')),
            organization TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            is_active INTEGER DEFAULT 1
        )
    ''')
    
    # OTP table for multi-factor authentication
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS otp_codes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            otp_code TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            expires_at TIMESTAMP NOT NULL,
            is_used INTEGER DEFAULT 0,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    ''')
    
    # Events table (created by Admins, tied to organization)
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_name TEXT NOT NULL,
            event_date TEXT NOT NULL,
            venue TEXT NOT NULL,
            description TEXT,
            max_capacity INTEGER DEFAULT 100,
            current_registrations INTEGER DEFAULT 0,
            created_by INTEGER NOT NULL,
            organization TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            is_active INTEGER DEFAULT 1,
            FOREIGN KEY (created_by) REFERENCES users(id)
        )
    ''')
    
    # Tickets table with encryption and signatures
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS tickets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            event_id INTEGER NOT NULL,
            ticket_code TEXT UNIQUE,
            ticket_data TEXT NOT NULL,
            encrypted_data TEXT NOT NULL,
            data_hash TEXT NOT NULL,
            digital_signature TEXT NOT NULL,
            qr_code_path TEXT,
            seat_number TEXT,
            issued_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            is_verified INTEGER DEFAULT 0,
            verified_at TIMESTAMP,
            verified_by INTEGER,
            is_used INTEGER DEFAULT 0,
            FOREIGN KEY (user_id) REFERENCES users(id),
            FOREIGN KEY (event_id) REFERENCES events(id),
            FOREIGN KEY (verified_by) REFERENCES users(id),
            UNIQUE(user_id, event_id)
        )
    ''')
    
    # Login attempts table (for security monitoring)
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS login_attempts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            attempt_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            success INTEGER DEFAULT 0,
            ip_address TEXT
        )
    ''')
    
    # Create RSA keys table for digital signatures
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS rsa_keys (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER UNIQUE NOT NULL,
            public_key TEXT NOT NULL,
            private_key TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    ''')
    
    # AES encryption keys table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS aes_keys (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_id INTEGER UNIQUE NOT NULL,
            encryption_key TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (event_id) REFERENCES events(id)
        )
    ''')
    
    # Event proposals table (Organizers propose, Admins approve)
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS event_proposals (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_name TEXT NOT NULL,
            event_date TEXT NOT NULL,
            venue TEXT NOT NULL,
            description TEXT,
            max_capacity INTEGER DEFAULT 100,
            proposed_by INTEGER NOT NULL,
            organization TEXT NOT NULL,
            proposed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            status TEXT DEFAULT 'pending' CHECK(status IN ('pending', 'approved', 'rejected')),
            reviewed_by INTEGER,
            reviewed_at TIMESTAMP,
            review_comment TEXT,
            created_event_id INTEGER,
            FOREIGN KEY (proposed_by) REFERENCES users(id),
            FOREIGN KEY (reviewed_by) REFERENCES users(id),
            FOREIGN KEY (created_event_id) REFERENCES events(id)
        )
    ''')
    
    conn.commit()
    conn.close()
    
    print("✅ Database initialized successfully!")
    print("📊 Tables created:")
    print("   - users (with role-based access)")
    print("   - otp_codes (for MFA)")
    print("   - events")
    print("   - event_proposals (Organizer → Admin workflow)")
    print("   - tickets (with encryption & signatures)")
    print("   - login_attempts (security monitoring)")
    print("   - rsa_keys (digital signatures)")
    print("   - aes_keys (ticket encryption)")

if __name__ == "__main__":
    init_database()
