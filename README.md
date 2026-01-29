# 🔐 Secure Event Registration and Verification System

**A comprehensive cryptographic security project implementing enterprise-grade authentication, encryption, and digital signatures**

---

## 📋 Project Overview

This system demonstrates a complete implementation of cryptographic security principles for event management, including:

- **User Authentication** with SHA-256 hashing and salt
- **Multi-Factor Authentication** with email-based OTP
- **Role-Based Access Control** (Admin, Organizer, Attendee)
- **AES-256 Encryption** for ticket confidentiality
- **RSA-2048 Digital Signatures** for authenticity
- **SHA-256 Integrity Hashing** for tamper detection
- **QR Code Generation** for ticket portability
- **Attack Prevention** (Replay, Forgery, Tampering, Brute Force)

---

## 🎯 Security Concepts Implemented

### **Phase 1: User Authentication** ✅
1. **Password Hashing** (SHA-256)
   - Random salt generation (32 bytes)
   - One-way cryptographic hashing
   - Protection against rainbow table attacks

2. **Secure Login**
   - Hash comparison (no plaintext storage)
   - Login attempt tracking
   - IP address logging

3. **Multi-Factor Authentication (MFA)**
   - Time-limited OTP (5 minutes validity)
   - Email delivery via SMTP over TLS
   - Out-of-band verification
   - One-time use enforcement

### **Phase 2: Role-Based Access Control** ✅
- **Admin**: Create events, manage system
- **Organizer**: Verify tickets at events
- **Attendee**: Register for events, receive tickets
- Least privilege principle
- Access control matrix

### **Phase 3: Cryptographic Ticket System** ✅
1. **Ticket Structure**
   ```
   Username | EventID | Timestamp | SeatNumber
   ```

2. **AES-256 Encryption** (Confidentiality)
   - Symmetric encryption (CBC mode)
   - Unique 256-bit key per event
   - Random IV per encryption

3. **SHA-256 Hashing** (Integrity)
   - Ticket data hash
   - Tamper detection
   - Verification before decryption

4. **RSA-2048 Digital Signature** (Authenticity)
   - Private key signing
   - Public key verification
   - Non-repudiation

5. **QR Code Encoding**
   ```
   ENC:<encrypted_data>|HASH:<sha256>|SIG:<rsa_signature>
   ```

### **Phase 4: Ticket Verification** ✅
Verification process:
1. Parse QR code data
2. Verify RSA signature (authenticity)
3. Decrypt AES data (confidentiality)
4. Verify SHA-256 hash (integrity)
5. Check replay attack (already used?)
6. Mark ticket as verified

### **Phase 5: Attack Prevention** ✅

| Attack Type | Protection Mechanism |
|------------|---------------------|
| **Password Theft** | SHA-256 + Random Salt |
| **Brute Force** | OTP + Login tracking |
| **Ticket Forgery** | RSA Digital Signature |
| **Data Tampering** | SHA-256 Integrity Hash |
| **Unauthorized Access** | Role-Based Access Control |
| **Replay Attack** | Timestamp + Single-Use Flag |
| **Man-in-the-Middle** | SMTP over TLS |

---

## 🚀 Installation & Setup

### **Prerequisites**
- Python 3.8 or higher
- pip (Python package manager)

### **Step 1: Clone/Download Project**
```bash
cd SECURE_EVENT_REGISTRATION
```

### **Step 2: Install Dependencies**
```bash
pip install -r requirements.txt
```

### **Step 3: Initialize Database**
```bash
python init_db.py
```

### **Step 4: Configure Email (Optional)**
Edit `auth/email_service.py`:
```python
SENDER_EMAIL = "your-email@gmail.com"
SENDER_PASSWORD = "your-app-password"  # Gmail App Password
```

**Gmail App Password Setup:**
1. Enable 2-Step Verification in your Google Account
2. Go to Security → 2-Step Verification → App Passwords
3. Generate new app password
4. Use it in the configuration

### **Step 5: Run Application**
```bash
python app.py
```

### **Step 6: Access System**
Open browser and navigate to:
```
http://localhost:5000
```

---

## 📖 Usage Guide

### **1. Registration**
1. Navigate to `/register`
2. Enter username, email, password
3. Select role (Admin/Organizer/Attendee)
4. System generates:
   - Salt (32 bytes random)
   - Password hash (SHA-256)
   - RSA keypair (2048-bit)

### **2. Login (Two-Factor)**
1. Navigate to `/login`
2. Enter username + password
3. System verifies hash
4. OTP sent to email (6-digit, 5-min validity)
5. Enter OTP to complete login

### **3. Admin: Create Event**
1. Login as Admin
2. Go to Dashboard
3. Fill event form:
   - Event name
   - Date
   - Venue
   - Capacity
   - Description
4. System generates AES-256 key for event

### **4. Attendee: Register for Event**
1. Login as Attendee
2. View available events
3. Click "Register for Event"
4. System generates:
   - Encrypted ticket (AES-256)
   - Integrity hash (SHA-256)
   - Digital signature (RSA-2048)
   - QR code with all data
5. Download/view ticket with QR code

### **5. Organizer: Verify Ticket**
1. Login as Organizer
2. Go to verification section
3. Scan QR code or paste data
4. System verifies:
   - RSA signature validity
   - AES decryption
   - SHA-256 hash match
   - Not previously used
5. Display results:
   - ✅ Valid: Show attendee details
   - ❌ Invalid: Show attack type

---

## 🏗️ Project Structure

```
SECURE_EVENT_REGISTRATION/
│
├── app.py                      # Main Flask application
├── init_db.py                  # Database initialization
├── requirements.txt            # Python dependencies
│
├── crypto/                     # Cryptographic modules
│   ├── __init__.py
│   ├── hashing.py             # SHA-256 implementation
│   ├── aes_encryption.py      # AES-256 encryption
│   ├── rsa_signature.py       # RSA digital signatures
│   └── qr_code.py             # QR code generation
│
├── auth/                       # Authentication modules
│   ├── __init__.py
│   ├── otp.py                 # OTP generation
│   └── email_service.py       # SMTP email service
│
├── templates/                  # HTML templates
│   ├── index.html             # Landing page
│   ├── register.html          # Registration page
│   ├── login.html             # Login + OTP page
│   └── dashboard.html         # Main dashboard
│
└── database.db                # SQLite database
```

---

## 🗄️ Database Schema

### **users**
- id, username, email, password_hash, salt, role, created_at, is_active

### **otp_codes**
- id, user_id, otp_code, created_at, expires_at, is_used

### **events**
- id, event_name, event_date, venue, description, max_capacity, current_registrations, created_by, is_active

### **tickets**
- id, user_id, event_id, ticket_data, encrypted_data, data_hash, digital_signature, qr_code_path, seat_number, issued_at, is_verified, verified_at, is_used

### **rsa_keys**
- id, user_id, public_key, private_key

### **aes_keys**
- id, event_id, encryption_key

### **login_attempts**
- id, username, attempt_time, success, ip_address

---

## 🎓 Viva/Faculty Explanation

### **One-Line Summary:**
*"This project implements a Secure Event Registration and Verification System using cryptographic hashing, AES encryption, RSA digital signatures, OTP-based multi-factor authentication, and role-based access control to ensure confidentiality, integrity, authenticity, and non-repudiation of event tickets."*

### **What is Done:**
- ✅ User authentication with SHA-256 hashing + salt
- ✅ Email-based OTP multi-factor authentication
- ✅ Role-based access control system
- ✅ Event creation and management
- ✅ AES-256 encrypted ticket generation
- ✅ RSA-2048 digital signatures
- ✅ QR code encoding/decoding
- ✅ Comprehensive ticket verification
- ✅ Attack prevention mechanisms

### **What Will Be Done (Demo):**
1. Show user registration with password hashing
2. Demonstrate two-factor login with OTP
3. Admin creates an event
4. Attendee registers and gets encrypted ticket
5. Show QR code with cryptographic data
6. Organizer verifies ticket
7. Demonstrate attack prevention (replay, forgery)

### **Security Guarantees:**
- **Confidentiality**: AES-256 encryption
- **Integrity**: SHA-256 hashing
- **Authenticity**: RSA digital signatures
- **Non-repudiation**: Digital signatures prove origin
- **Availability**: Role-based access ensures authorized access only

---

## 🔬 Testing Cryptographic Modules

Test individual components:

```bash
# Test hashing
python crypto/hashing.py

# Test AES encryption
python crypto/aes_encryption.py

# Test RSA signatures
python crypto/rsa_signature.py

# Test OTP generation
python auth/otp.py

# Test QR codes
python crypto/qr_code.py
```

---

## 📸 Screenshots Guide

For your report/presentation, capture:

1. **Landing Page** - Security features showcase
2. **Registration** - Role selection
3. **Login** - Two-factor authentication
4. **Admin Dashboard** - Event creation
5. **Event List** - Available events
6. **Ticket View** - Encrypted QR code
7. **Ticket Details** - Cryptographic data
8. **Verification Success** - Valid ticket
9. **Verification Failure** - Attack detection
10. **Database View** - Encrypted data storage

---

## 🛡️ Security Analysis

### **Cryptographic Algorithms Used:**
- **SHA-256**: Password hashing, data integrity
- **AES-256-CBC**: Symmetric encryption
- **RSA-2048**: Asymmetric signatures
- **Random Number Generation**: Salt, IV, keys

### **Key Management:**
- AES keys stored per event in database
- RSA private keys stored securely
- Salt unique per user
- IV unique per encryption

### **Attack Resistance:**
✅ **Rainbow Table**: Unique salt per password  
✅ **Brute Force**: OTP requirement + attempt logging  
✅ **Replay Attack**: Single-use flag + timestamp  
✅ **Forgery**: RSA signature verification  
✅ **Tampering**: SHA-256 hash comparison  
✅ **MITM**: TLS encryption for email  

---

## 🎯 Learning Outcomes

After completing this project, you understand:

1. **Cryptographic Hashing** - One-way functions, salt, rainbow tables
2. **Symmetric Encryption** - AES, block ciphers, modes of operation
3. **Asymmetric Cryptography** - RSA, public/private keys
4. **Digital Signatures** - Authentication, non-repudiation
5. **Multi-Factor Authentication** - OTP, out-of-band verification
6. **Access Control** - RBAC, least privilege
7. **Attack Vectors** - Common attacks and defenses
8. **Secure Development** - Best practices in cryptographic implementation

---

## 📚 References

- **NIST Cryptographic Standards**: [https://csrc.nist.gov/](https://csrc.nist.gov/)
- **Flask Documentation**: [https://flask.palletsprojects.com/](https://flask.palletsprojects.com/)
- **PyCryptodome**: [https://pycryptodome.readthedocs.io/](https://pycryptodome.readthedocs.io/)

---

## 👨‍💻 Developer

**Cryptographic Security Project**  
Developed as an educational demonstration of enterprise-grade security principles.

---

## 📝 License

Educational use only. Not for production deployment without proper security audit.

---

## ⚠️ Important Notes

1. **Email Configuration**: Update SMTP credentials for actual email delivery
2. **Production Security**: Use environment variables for secrets
3. **Database**: SQLite for demo; use PostgreSQL for production
4. **HTTPS**: Deploy with SSL/TLS certificates
5. **Key Storage**: Consider HSM for production key management

---

## 🎉 Conclusion

This project successfully demonstrates all major cryptographic security concepts in a practical, working application. It provides hands-on experience with:

- Cryptographic algorithms (SHA-256, AES-256, RSA-2048)
- Security principles (CIA triad)
- Attack prevention techniques
- Secure software development practices

Perfect for academic presentations, security demonstrations, and learning cryptographic implementation!

**Built with ❤️ and 🔐**
