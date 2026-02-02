"""
🔐 SECURE EVENT REGISTRATION AND VERIFICATION SYSTEM
Implements all cryptographic security features

PHASES IMPLEMENTED:
✅ Phase 1: User Authentication (Hash + Salt + OTP)
✅ Phase 2: Role-Based Access Control
✅ Phase 3: Event & Ticket System (AES + RSA + QR)
✅ Phase 4: Ticket Verification
✅ Phase 5: Security Features
"""

from flask import Flask, render_template, request, jsonify, session, redirect, url_for, send_file
import sqlite3
from datetime import datetime
import os
import json

# Import our crypto modules
from crypto.hashing import generate_salt, hash_password, verify_password, hash_data, verify_data_integrity
from crypto.aes_encryption import AESCipher, generate_aes_key
from crypto.rsa_signature import RSASignature, generate_rsa_keypair
from crypto.qr_code import generate_qr_code
from auth.otp import generate_otp, get_otp_expiry, is_otp_expired
from auth.email_service import send_otp_email, send_welcome_email

app = Flask(__name__)
app.secret_key = os.urandom(24)  # Secure random secret key

# Database connection helper
def get_db():
    """Get database connection with improved concurrency handling"""
    conn = sqlite3.connect('database.db', timeout=10.0)  # 10 second timeout
    conn.row_factory = sqlite3.Row
    # Enable WAL mode for better concurrent access
    conn.execute('PRAGMA journal_mode=WAL')
    conn.execute('PRAGMA busy_timeout=5000')  # 5 second busy timeout
    return conn

# ============================================================================
# PHASE 1: USER AUTHENTICATION
# ============================================================================

@app.route('/')
def index():
    """Landing page"""
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    return render_template('index.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    """
    User Registration with SHA-256 + Salt
    
    Security Concepts:
        - Cryptographic Hashing (SHA-256)
        - Random Salt Generation
        - Salted Password Storage
    """
    if request.method == 'GET':
        return render_template('register.html')
    
    data = request.get_json()
    username = data.get('username')
    email = data.get('email')
    password = data.get('password')
    role = data.get('role')  # Admin, Organizer, Attendee
    organization = data.get('organization')  # ✅ NEW: Organization field
    
    # Validate input
    if not all([username, email, password, role, organization]):
        return jsonify({'success': False, 'message': 'All fields are required'}), 400
    
    if role not in ['Admin', 'Organizer', 'Attendee']:
        return jsonify({'success': False, 'message': 'Invalid role'}), 400
    
    try:
        conn = get_db()
        cursor = conn.cursor()
        
        # Check if user exists
        cursor.execute('SELECT id FROM users WHERE username = ? OR email = ?', (username, email))
        if cursor.fetchone():
            return jsonify({'success': False, 'message': 'Username or email already exists'}), 400
        
        # Generate salt and hash password
        salt = generate_salt()
        password_hash = hash_password(password, salt)
        
        # Insert user with organization
        cursor.execute('''
            INSERT INTO users (username, email, password_hash, salt, role, organization)
            VALUES (?, ?, ?, ?, ?, ?)
        ''', (username, email, password_hash, salt, role, organization))
        
        user_id = cursor.lastrowid
        
        # Generate RSA keypair for this user (for signing tickets later)
        private_key, public_key = generate_rsa_keypair()
        cursor.execute('''
            INSERT INTO rsa_keys (user_id, public_key, private_key)
            VALUES (?, ?, ?)
        ''', (user_id, public_key, private_key))
        
        conn.commit()
        conn.close()
        
        # Send welcome email
        try:
            send_welcome_email(email, username, role)
        except:
            pass  # Don't fail registration if email fails
        
        return jsonify({
            'success': True,
            'message': f'Registration successful! Welcome, {username} ({role})',
            'user_id': user_id
        })
        
    except Exception as e:
        return jsonify({'success': False, 'message': f'Registration failed: {str(e)}'}), 500

@app.route('/login', methods=['GET', 'POST'])
def login():
    """
    Secure Login - Phase 1 of authentication
    Verifies username and password hash
    
    Security Concepts:
        - Hash comparison (not plaintext)
        - Brute force protection tracking
    """
    if request.method == 'GET':
        return render_template('login.html')
    
    data = request.get_json()
    username = data.get('username')
    password = data.get('password')
    
    if not all([username, password]):
        return jsonify({'success': False, 'message': 'Username and password required'}), 400
    
    try:
        conn = get_db()
        cursor = conn.cursor()
        
        # Get user
        cursor.execute('''
            SELECT id, username, email, password_hash, salt, role, organization, is_active 
            FROM users 
            WHERE username = ?
        ''', (username,))
        
        user = cursor.fetchone()
        
        # Log login attempt
        cursor.execute('''
            INSERT INTO login_attempts (username, success, ip_address)
            VALUES (?, ?, ?)
        ''', (username, 0, request.remote_addr))
        
        if not user:
            conn.commit()
            conn.close()
            return jsonify({'success': False, 'message': 'Invalid credentials'}), 401
        
        if not user['is_active']:
            conn.commit()
            conn.close()
            return jsonify({'success': False, 'message': 'Account is disabled'}), 401
        
        # Verify password
        if not verify_password(password, user['salt'], user['password_hash']):
            conn.commit()
            conn.close()
            return jsonify({'success': False, 'message': 'Invalid credentials'}), 401
        
        # Update login attempt as successful
        cursor.execute('''
            UPDATE login_attempts 
            SET success = 1 
            WHERE id = (
                SELECT id FROM login_attempts
                WHERE username = ? AND success = 0
                ORDER BY attempt_time DESC
                LIMIT 1
            )
        ''', (username,))
        
        # Generate OTP for MFA
        otp = generate_otp()
        expiry = get_otp_expiry(5)  # 5 minutes validity
        
        cursor.execute('''
            INSERT INTO otp_codes (user_id, otp_code, expires_at)
            VALUES (?, ?, ?)
        ''', (user['id'], otp, expiry))
        
        conn.commit()
        conn.close()
        
        # Send OTP via email
        try:
            send_otp_email(user['email'], otp, username)
        except:
            # For development, also return OTP in response
            print(f"OTP for {username}: {otp}")
        
        # Store temporary session data
        session['temp_user_id'] = user['id']
        session['awaiting_otp'] = True
        
        return jsonify({
            'success': True,
            'message': 'Password verified. OTP sent to your email.',
            'requires_otp': True
        })
        
    except Exception as e:
        return jsonify({'success': False, 'message': f'Login failed: {str(e)}'}), 500

@app.route('/verify-otp', methods=['POST'])
def verify_otp():
    """
    Verify OTP - Phase 2 of authentication (MFA)
    
    Security Concepts:
        - Two-Factor Authentication
        - Out-of-Band Verification
        - Time-limited validity
        - One-time use
    """
    if not session.get('awaiting_otp'):
        return jsonify({'success': False, 'message': 'No OTP verification pending'}), 400
    
    data = request.get_json()
    otp = data.get('otp')
    
    if not otp:
        return jsonify({'success': False, 'message': 'OTP required'}), 400
    
    try:
        conn = get_db()
        cursor = conn.cursor()
        
        user_id = session.get('temp_user_id')
        
        # Get latest unused OTP for this user
        cursor.execute('''
            SELECT id, otp_code, expires_at, is_used
            FROM otp_codes
            WHERE user_id = ? AND is_used = 0
            ORDER BY created_at DESC
            LIMIT 1
        ''', (user_id,))
        
        otp_record = cursor.fetchone()
        
        if not otp_record:
            conn.close()
            return jsonify({'success': False, 'message': 'No valid OTP found'}), 401
        
        # Check if expired
        if is_otp_expired(otp_record['expires_at']):
            conn.close()
            return jsonify({'success': False, 'message': 'OTP has expired'}), 401
        
        # Verify OTP
        if otp != otp_record['otp_code']:
            conn.close()
            return jsonify({'success': False, 'message': 'Invalid OTP'}), 401
        
        # Mark OTP as used
        cursor.execute('''
            UPDATE otp_codes 
            SET is_used = 1 
            WHERE id = ?
        ''', (otp_record['id'],))
        
        # Get user details
        cursor.execute('''
            SELECT id, username, email, role, organization 
            FROM users 
            WHERE id = ?
        ''', (user_id,))
        
        user = cursor.fetchone()
        
        conn.commit()
        conn.close()
        
        # Create full session
        session.clear()
        session['user_id'] = user['id']
        session['username'] = user['username']
        session['email'] = user['email']
        session['role'] = user['role']
        session['organization'] = user['organization']  # ✅ Store organization in session
        session['logged_in'] = True
        
        return jsonify({
            'success': True,
            'message': f'Login successful! Welcome, {user["username"]}',
            'user': {
                'id': user['id'],
                'username': user['username'],
                'email': user['email'],
                'role': user['role']
            }
        })
        
    except Exception as e:
        return jsonify({'success': False, 'message': f'OTP verification failed: {str(e)}'}), 500

# ============================================================================
# PHASE 2: ROLE-BASED ACCESS CONTROL
# ============================================================================

def require_login(f):
    """Decorator to require login"""
    from functools import wraps
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            return jsonify({'success': False, 'message': 'Authentication required'}), 401
        return f(*args, **kwargs)
    return decorated_function

def require_role(role):
    """Decorator to require specific role"""
    from functools import wraps
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            if session.get('role') != role:
                return jsonify({'success': False, 'message': f'Access denied. {role} role required.'}), 403
            return f(*args, **kwargs)
        return decorated_function
    return decorator

@app.route('/dashboard')
@require_login
def dashboard():
    """
    Main dashboard - role-specific views
    
    Security Concept:
        - Role-Based Access Control (RBAC)
        - Least Privilege Principle
    """
    return render_template('dashboard.html', 
                         username=session.get('username'),
                         role=session.get('role'),
                         organization=session.get('organization'))

# ============================================================================
# PHASE 3: EVENT CREATION & MANAGEMENT (Admin only)
# ============================================================================

@app.route('/create-event', methods=['POST'])
@require_login
@require_role('Admin')
def create_event():
    """
    Create new event (Admin only)
    
    Security Concept:
        - Role-Based Authorization
        - Admin-only resource creation
    """
    data = request.get_json()
    event_name = data.get('event_name')
    event_date = data.get('event_date')
    venue = data.get('venue')
    description = data.get('description', '')
    max_capacity = data.get('max_capacity', 100)
    
    if not all([event_name, event_date, venue]):
        return jsonify({'success': False, 'message': 'Missing required fields'}), 400
    
    try:
        conn = get_db()
        cursor = conn.cursor()
        
        # Create event tied to admin's organization
        organization = session.get('organization')
        cursor.execute('''
            INSERT INTO events (event_name, event_date, venue, description, max_capacity, created_by, organization)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        ''', (event_name, event_date, venue, description, max_capacity, session['user_id'], organization))
        
        event_id = cursor.lastrowid
        
        # Generate AES key for this event's tickets
        aes_key = generate_aes_key()
        cursor.execute('''
            INSERT INTO aes_keys (event_id, encryption_key)
            VALUES (?, ?)
        ''', (event_id, aes_key))
        
        conn.commit()
        conn.close()
        
        return jsonify({
            'success': True,
            'message': f'Event "{event_name}" created successfully!',
            'event_id': event_id
        })
        
    except Exception as e:
        return jsonify({'success': False, 'message': f'Failed to create event: {str(e)}'}), 500

@app.route('/events', methods=['GET'])
def get_events():
    """Get all active events"""
    try:
        conn = get_db()
        cursor = conn.cursor()
        
        cursor.execute('''
            SELECT e.*, u.username as created_by_name
            FROM events e
            JOIN users u ON e.created_by = u.id
            WHERE e.is_active = 1
            ORDER BY e.event_date ASC
        ''')
        
        events = [dict(row) for row in cursor.fetchall()]
        conn.close()
        
        return jsonify({'success': True, 'events': events})
        
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500

# ============================================================================
# EVENT PROPOSAL SYSTEM (Organizer → Admin Workflow)
# ============================================================================

@app.route('/propose-event', methods=['POST'])
@require_login
@require_role('Organizer')
def propose_event():
    """
    Organizer proposes an event to Admin for approval
    
    Security Concept:
        - Role-Based Workflow
        - Organizer can propose but not directly create
        - Admin has final approval authority
    """
    data = request.get_json()
    event_name = data.get('event_name')
    event_date = data.get('event_date')
    venue = data.get('venue')
    description = data.get('description', '')
    max_capacity = data.get('max_capacity', 100)
    
    if not all([event_name, event_date, venue]):
        return jsonify({'success': False, 'message': 'Missing required fields'}), 400
    
    try:
        conn = get_db()
        cursor = conn.cursor()
        
        # Create proposal tied to organizer's organization
        organization = session.get('organization')
        cursor.execute('''
            INSERT INTO event_proposals (event_name, event_date, venue, description, max_capacity, proposed_by, organization)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        ''', (event_name, event_date, venue, description, max_capacity, session['user_id'], organization))
        
        proposal_id = cursor.lastrowid
        
        conn.commit()
        conn.close()
        
        return jsonify({
            'success': True,
            'message': f'Event proposal "{event_name}" submitted to Admin for review!',
            'proposal_id': proposal_id
        })
        
    except Exception as e:
        return jsonify({'success': False, 'message': f'Failed to submit proposal: {str(e)}'}), 500

@app.route('/event-proposals', methods=['GET'])
@require_login
def get_event_proposals():
    """
    Get event proposals (Admin sees all, Organizer sees own)
    """
    try:
        conn = get_db()
        cursor = conn.cursor()
        
        if session.get('role') == 'Admin':
            # ✅ Admin sees ONLY proposals from THEIR organization
            cursor.execute('''
                SELECT p.*, u.username as proposed_by_name, r.username as reviewed_by_name
                FROM event_proposals p
                JOIN users u ON p.proposed_by = u.id
                LEFT JOIN users r ON p.reviewed_by = r.id
                WHERE p.organization = ?
                ORDER BY 
                    CASE WHEN p.status = 'pending' THEN 0 ELSE 1 END,
                    p.proposed_at DESC
            ''', (session.get('organization'),))
        elif session.get('role') == 'Organizer':
            # Organizer sees only their proposals
            cursor.execute('''
                SELECT p.*, u.username as proposed_by_name, r.username as reviewed_by_name
                FROM event_proposals p
                JOIN users u ON p.proposed_by = u.id
                LEFT JOIN users r ON p.reviewed_by = r.id
                WHERE p.proposed_by = ?
                ORDER BY p.proposed_at DESC
            ''', (session['user_id'],))
        else:
            conn.close()
            return jsonify({'success': False, 'message': 'Access denied'}), 403
        
        proposals = [dict(row) for row in cursor.fetchall()]
        conn.close()
        
        return jsonify({'success': True, 'proposals': proposals})
        
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500

@app.route('/approve-proposal/<int:proposal_id>', methods=['POST'])
@require_login
@require_role('Admin')
def approve_proposal(proposal_id):
    """
    Admin approves proposal and creates the event
    
    Security Concept:
        - Admin-only approval authority
        - Automatic event creation upon approval
    """
    data = request.get_json()
    comment = data.get('comment', 'Approved')
    
    try:
        conn = get_db()
        cursor = conn.cursor()
        
        # Get proposal details
        cursor.execute('''
            SELECT * FROM event_proposals 
            WHERE id = ? AND status = 'pending'
        ''', (proposal_id,))
        
        proposal = cursor.fetchone()
        
        if not proposal:
            conn.close()
            return jsonify({'success': False, 'message': 'Proposal not found or already reviewed'}), 404
        
        # ✅ CHECK: Admin can only approve proposals from THEIR organization
        admin_organization = session.get('organization')
        proposal_organization = proposal['organization']
        
        if admin_organization != proposal_organization:
            conn.close()
            return jsonify({
                'success': False, 
                'message': f'Access Denied! You can only approve events for {admin_organization}. This proposal is from {proposal_organization}.'
            }), 403
        
        # Create the event with the proposal's organization
        cursor.execute('''
            INSERT INTO events (event_name, event_date, venue, description, max_capacity, created_by, organization)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        ''', (proposal['event_name'], proposal['event_date'], proposal['venue'], 
              proposal['description'], proposal['max_capacity'], session['user_id'], proposal_organization))
        
        event_id = cursor.lastrowid
        
        # Generate AES key for this event's tickets
        aes_key = generate_aes_key()
        cursor.execute('''
            INSERT INTO aes_keys (event_id, encryption_key)
            VALUES (?, ?)
        ''', (event_id, aes_key))
        
        # Update proposal status
        cursor.execute('''
            UPDATE event_proposals 
            SET status = 'approved', 
                reviewed_by = ?, 
                reviewed_at = ?,
                review_comment = ?,
                created_event_id = ?
            WHERE id = ?
        ''', (session['user_id'], datetime.now().strftime('%Y-%m-%d %H:%M:%S'), 
              comment, event_id, proposal_id))
        
        conn.commit()
        conn.close()
        
        return jsonify({
            'success': True,
            'message': f'Proposal approved! Event "{proposal["event_name"]}" created.',
            'event_id': event_id
        })
        
    except Exception as e:
        return jsonify({'success': False, 'message': f'Failed to approve proposal: {str(e)}'}), 500

@app.route('/reject-proposal/<int:proposal_id>', methods=['POST'])
@require_login
@require_role('Admin')
def reject_proposal(proposal_id):
    """
    Admin rejects proposal with reason
    
    Security Concept:
        - Admin-only rejection authority
        - Recorded audit trail
    """
    data = request.get_json()
    comment = data.get('comment', 'Rejected')
    
    try:
        conn = get_db()
        cursor = conn.cursor()
        
        # Update proposal status
        cursor.execute('''
            UPDATE event_proposals 
            SET status = 'rejected', 
                reviewed_by = ?, 
                reviewed_at = ?,
                review_comment = ?
            WHERE id = ? AND status = 'pending'
        ''', (session['user_id'], datetime.now().strftime('%Y-%m-%d %H:%M:%S'), 
              comment, proposal_id))
        
        if cursor.rowcount == 0:
            conn.close()
            return jsonify({'success': False, 'message': 'Proposal not found or already reviewed'}), 404
        
        conn.commit()
        conn.close()
        
        return jsonify({
            'success': True,
            'message': 'Proposal rejected.'
        })
        
    except Exception as e:
        return jsonify({'success': False, 'message': f'Failed to reject proposal: {str(e)}'}), 500


# ============================================================================
# PHASE 3: TICKET GENERATION (AES + RSA + QR)
# ============================================================================

@app.route('/register-event', methods=['POST'])
@require_login
def register_event():
    """
    Register for event and generate secure ticket
    
    Security Implementation:
        1. Create ticket data (username | event_id | timestamp | seat)
        2. Encrypt with AES-256
        3. Hash with SHA-256 (integrity)
        4. Sign with RSA (authenticity)
        5. Encode in QR code
    
    Security Concepts:
        - Confidentiality (AES encryption)
        - Integrity (SHA-256 hash)
        - Authenticity (RSA signature)
        - Non-repudiation
        - Portability (QR code)
    """
    data = request.get_json()
    event_id = data.get('event_id')
    
    if not event_id:
        return jsonify({'success': False, 'message': 'Event ID required'}), 400
    
    try:
        conn = get_db()
        cursor = conn.cursor()
        
        # Check if already registered
        cursor.execute('''
            SELECT id FROM tickets 
            WHERE user_id = ? AND event_id = ?
        ''', (session['user_id'], event_id))
        
        if cursor.fetchone():
            conn.close()
            return jsonify({'success': False, 'message': 'Already registered for this event'}), 400
        
        # Check event capacity
        cursor.execute('''
            SELECT max_capacity, current_registrations, event_name
            FROM events 
            WHERE id = ? AND is_active = 1
        ''', (event_id,))
        
        event = cursor.fetchone()
        if not event:
            conn.close()
            return jsonify({'success': False, 'message': 'Event not found'}), 404
        
        if event['current_registrations'] >= event['max_capacity']:
            conn.close()
            return jsonify({'success': False, 'message': 'Event is full'}), 400
        
        # Generate seat number
        seat_number = f"{chr(65 + (event['current_registrations'] // 10))}-{(event['current_registrations'] % 10) + 1}"
        
        # Step 1: Create ticket data
        timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        ticket_data = f"{session['username']}|{event_id}|{timestamp}|{seat_number}"
        
        # Step 2: Get AES key for this event and encrypt
        cursor.execute('SELECT encryption_key FROM aes_keys WHERE event_id = ?', (event_id,))
        aes_key_row = cursor.fetchone()
        
        aes_cipher = AESCipher(aes_key_row['encryption_key'])
        encrypted_data = aes_cipher.encrypt(ticket_data)
        
        # Step 3: Hash the ticket data (integrity)
        data_hash = hash_data(ticket_data)
        
        # Step 4: Digital signature (get admin's RSA private key)
        cursor.execute('''
            SELECT rsa_keys.private_key, rsa_keys.public_key
            FROM rsa_keys
            JOIN users ON rsa_keys.user_id = users.id
            WHERE users.role = 'Admin'
            LIMIT 1
        ''')
        
        rsa_keys = cursor.fetchone()
        if not rsa_keys:
            conn.close()
            return jsonify({'success': False, 'message': 'System RSA keys not found'}), 500
        
        rsa_signer = RSASignature(rsa_keys['private_key'], rsa_keys['public_key'])
        digital_signature = rsa_signer.sign_data(ticket_data)
        
        # Save ticket first to get ticket ID
        cursor.execute('''
            INSERT INTO tickets (user_id, event_id, ticket_data, encrypted_data, 
                               data_hash, digital_signature, seat_number)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        ''', (session['user_id'], event_id, ticket_data, encrypted_data, 
              data_hash, digital_signature, seat_number))
        
        ticket_id = cursor.lastrowid
        
        # Generate simple 10-character verification code
        import random
        import string
        verification_code = ''.join(random.choices(string.ascii_uppercase + string.digits, k=10))
        
        # Generate QR code with just the verification code (simple and clean!)
        qr_code_base64 = generate_qr_code(verification_code)
        
        # Update ticket with verification code and QR
        cursor.execute('''
            UPDATE tickets 
            SET ticket_code = ?, qr_code_path = ?
            WHERE id = ?
        ''', (verification_code, qr_code_base64, ticket_id))
        
        # Update event registration count
        cursor.execute('''
            UPDATE events 
            SET current_registrations = current_registrations + 1 
            WHERE id = ?
        ''', (event_id,))
        
        conn.commit()
        conn.close()
        
        return jsonify({
            'success': True,
            'message': f'Successfully registered for {event["event_name"]}!',
            'ticket': {
                'id': ticket_id,
                'seat_number': seat_number,
                'qr_code': qr_code_base64,
                'event_name': event['event_name']
            }
        })
        
    except Exception as e:
        return jsonify({'success': False, 'message': f'Registration failed: {str(e)}'}), 500

@app.route('/my-tickets')
@require_login
def my_tickets():
    """Get user's tickets"""
    try:
        conn = get_db()
        cursor = conn.cursor()
        
        cursor.execute('''
            SELECT t.*, e.event_name, e.event_date, e.venue
            FROM tickets t
            JOIN events e ON t.event_id = e.id
            WHERE t.user_id = ?
            ORDER BY t.issued_at DESC
        ''', (session['user_id'],))
        
        tickets = [dict(row) for row in cursor.fetchall()]
        conn.close()
        
        return jsonify({'success': True, 'tickets': tickets})
        
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500

# ============================================================================
# PHASE 4: TICKET VERIFICATION (Organizer)
# ============================================================================

@app.route('/verify-ticket', methods=['POST'])
@require_login
@require_role('Organizer')
def verify_ticket():
    """
    Verify ticket using short ticket code
    
    Verification Process:
        1. Look up ticket by code
        2. Verify digital signature (RSA)
        3. Verify hash (integrity)
        4. Check if already used (replay attack prevention)
        5. Display event details
        6. Mark as verified
    
    Security Concepts:
        - Authenticity verification
        - Integrity verification
        - Replay attack prevention
        - Non-repudiation
    """
    data = request.get_json()
    ticket_code = data.get('ticket_code', '').strip().upper()
    
    if not ticket_code:
        return jsonify({'success': False, 'message': 'Ticket code required'}), 400
    
    try:
        conn = get_db()
        cursor = conn.cursor()
        
        # Get ticket by code
        cursor.execute('''
            SELECT t.*, e.event_name, e.event_date, e.venue, u.username
            FROM tickets t
            JOIN events e ON t.event_id = e.id
            JOIN users u ON t.user_id = u.id
            WHERE t.ticket_code = ?
        ''', (ticket_code,))
        
        ticket = cursor.fetchone()
        
        if not ticket:
            conn.close()
            return jsonify({
                'success': False, 
                'message': f'❌ Ticket code "{ticket_code}" not found in system'
            }), 404
        
        # Check if already used (Replay Attack Prevention)
        if ticket['is_used']:
            conn.close()
            return jsonify({
                'success': False,
                'message': '⚠️ REPLAY ATTACK DETECTED!',
                'details': 'This ticket was already used and cannot be reused.',
                'attack_type': 'Replay Attack',
                'ticket_info': {
                    'code': ticket_code,
                    'attendee': ticket['username'],
                    'event': ticket['event_name'],
                    'seat': ticket['seat_number'],
                    'already_verified_at': ticket['verified_at']
                }
            }), 403
        
        # Verify Digital Signature (Authenticity Check)
        cursor.execute('''
            SELECT public_key FROM rsa_keys
            JOIN users ON rsa_keys.user_id = users.id
            WHERE users.role = 'Admin'
            LIMIT 1
        ''')
        
        rsa_keys = cursor.fetchone()
        rsa_verifier = RSASignature(public_key=rsa_keys['public_key'])
        
        # Decrypt ticket data for verification
        cursor.execute('SELECT encryption_key FROM aes_keys WHERE event_id = ?', (ticket['event_id'],))
        aes_key_row = cursor.fetchone()
        aes_cipher = AESCipher(aes_key_row['encryption_key'])
        
        decrypted_data = aes_cipher.decrypt(ticket['encrypted_data'])
        
        # Verify signature
        if not rsa_verifier.verify_signature(decrypted_data, ticket['digital_signature']):
            conn.close()
            return jsonify({
                'success': False,
                'message': '⚠️ FORGERY DETECTED!',
                'details': 'Digital signature is invalid. This ticket was not issued by the system.',
                'attack_type': 'Ticket Forgery'
            }), 403
        
        # Verify Hash (Integrity Check)
        if not verify_data_integrity(decrypted_data, ticket['data_hash']):
            conn.close()
            return jsonify({
                'success': False,
                'message': '⚠️ TAMPERING DETECTED!',
                'details': 'Ticket data has been modified. Hash verification failed.',
                'attack_type': 'Data Tampering'
            }), 403
        
        # All security checks passed! Mark ticket as used
        cursor.execute('''
            UPDATE tickets 
            SET is_verified = 1, verified_at = ?, verified_by = ?, is_used = 1
            WHERE id = ?
        ''', (datetime.now().strftime('%Y-%m-%d %H:%M:%S'), session['user_id'], ticket['id']))
        
        conn.commit()
        conn.close()
        
        # Parse decrypted data
        username, event_id, timestamp, seat = decrypted_data.split('|')
        
        return jsonify({
            'success': True,
            'message': '✅ TICKET VERIFIED SUCCESSFULLY!',
            'verification_status': 'APPROVED',
            'ticket_info': {
                'ticket_code': ticket_code,
                'attendee_name': ticket['username'],
                'event_name': ticket['event_name'],
                'event_date': ticket['event_date'],
                'venue': ticket['venue'],
                'seat_number': ticket['seat_number'],
                'issued_at': ticket['issued_at'],
                'verified_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                'verified_by': session['username']
            },
            'security_checks': {
                'digital_signature': '✓ Valid (Authenticity confirmed)',
                'data_integrity': '✓ Valid (No tampering detected)',
                'replay_prevention': '✓ Valid (First time use)'
            }
        })
        
    except Exception as e:
        return jsonify({'success': False, 'message': f'Verification failed: {str(e)}'}), 500

# ============================================================================
# UTILITY ROUTES
# ============================================================================

@app.route('/logout')
def logout():
    """Logout user"""
    session.clear()
    return redirect(url_for('index'))

@app.route('/stats')
@require_login
def get_stats():
    """
    Get system statistics with role-based access control
    
    Security Concept:
        - Attendees see only: Events count and their own tickets
        - Admins see everything: All users, all tickets, verified tickets
        - Organizers see: Events and tickets they have verified
    """
    try:
        conn = get_db()
        cursor = conn.cursor()
        user_role = session.get('role')
        user_id = session.get('user_id')
        
        # Events - visible to all roles
        cursor.execute('SELECT COUNT(*) as count FROM events WHERE is_active = 1')
        event_count = cursor.fetchone()['count']
        
        if user_role == 'Admin':
            # Admin sees EVERYTHING
            cursor.execute('SELECT COUNT(*) as count FROM users')
            user_count = cursor.fetchone()['count']
            
            cursor.execute('SELECT COUNT(*) as count FROM tickets')
            ticket_count = cursor.fetchone()['count']
            
            cursor.execute('SELECT COUNT(*) as count FROM tickets WHERE is_verified = 1')
            verified_count = cursor.fetchone()['count']
            
            conn.close()
            
            return jsonify({
                'success': True,
                'stats': {
                    'users': user_count,
                    'events': event_count,
                    'tickets_issued': ticket_count,
                    'tickets_verified': verified_count
                }
            })
            
        elif user_role == 'Organizer':
            # Organizer sees events and tickets they verified
            cursor.execute('SELECT COUNT(*) as count FROM tickets')
            ticket_count = cursor.fetchone()['count']
            
            cursor.execute('SELECT COUNT(*) as count FROM tickets WHERE is_verified = 1 AND verified_by = ?', (user_id,))
            verified_count = cursor.fetchone()['count']
            
            conn.close()
            
            return jsonify({
                'success': True,
                'stats': {
                    'users': 0,  # Hidden from organizer
                    'events': event_count,
                    'tickets_issued': ticket_count,
                    'tickets_verified': verified_count
                }
            })
            
        elif user_role == 'Attendee':
            # Attendee sees ONLY events and their own tickets
            cursor.execute('SELECT COUNT(*) as count FROM tickets WHERE user_id = ?', (user_id,))
            my_tickets = cursor.fetchone()['count']
            
            cursor.execute('SELECT COUNT(*) as count FROM tickets WHERE user_id = ? AND is_verified = 1', (user_id,))
            my_verified = cursor.fetchone()['count']
            
            conn.close()
            
            return jsonify({
                'success': True,
                'stats': {
                    'users': 0,  # Hidden from attendee
                    'events': event_count,
                    'tickets_issued': my_tickets,  # Only their own tickets
                    'tickets_verified': my_verified  # Only their own verified tickets
                }
            })
        
        else:
            conn.close()
            return jsonify({'success': False, 'message': 'Invalid role'}), 403
        
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500

if __name__ == '__main__':
    # Initialize database if it doesn't exist
    if not os.path.exists('database.db'):
        print("Database not found. Please run 'python init_db.py' first.")
    
    print("""
    ╔══════════════════════════════════════════════════════════════╗
    ║  🔐 SECURE EVENT REGISTRATION & VERIFICATION SYSTEM          ║
    ╠══════════════════════════════════════════════════════════════╣
    ║  ✅ SHA-256 Password Hashing with Salt                       ║
    ║  ✅ Email OTP (Multi-Factor Authentication)                  ║
    ║  ✅ RoleBased Access Control (Admin/Organizer/Attendee)   ║
    ║  ✅ AES-256 Ticket Encryption                                ║
    ║  ✅ RSA-2048 Digital Signatures                              ║
    ║  ✅ SHA-256 Integrity Hashes                                 ║
    ║  ✅ QR Code Generation                                       ║
    ║  ✅ Ticket Verification System                               ║
    ║  ✅ Replay Attack Prevention                                 ║
    ╚══════════════════════════════════════════════════════════════╝
    """)
    
    app.run(debug=True, host='0.0.0.0', port=5000)
