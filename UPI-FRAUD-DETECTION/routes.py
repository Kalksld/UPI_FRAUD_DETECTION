import os
import logging

from datetime import datetime
from flask import render_template, request, redirect, url_for, flash, session, jsonify
from flask_login import LoginManager, login_user, login_required, logout_user, current_user
from werkzeug.utils import secure_filename
from app import app, db
from models import User, Transaction, UPIValidation, ScreenshotValidation, FraudAlert, QRValidation
from fraud_detector import FraudDetector
from upi_validator import UPIValidator
from ocr_processor import OCRProcessor
from qr_validator import QRCodeValidator

from database_manager import db_manager
import json

# Initialize Flask-Login
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'
login_manager.login_message = 'Please log in to access this page.'

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

# Initialize components
fraud_detector = FraudDetector()
upi_validator = UPIValidator()
ocr_processor = OCRProcessor()
qr_validator = QRCodeValidator()

# Configure upload folder
UPLOAD_FOLDER = 'uploads'
if not os.path.exists(UPLOAD_FOLDER):
    os.makedirs(UPLOAD_FOLDER)
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024  # 16MB max file size

@app.route('/')
def index():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))
    return render_template('index.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        email = request.form['email']
        password = request.form['password']
        first_name = request.form.get('first_name', '')
        last_name = request.form.get('last_name', '')
        phone = request.form.get('phone', '')
        
        # Check if user already exists
        if User.query.filter_by(username=username).first():
            flash('Username already exists. Please choose a different one.', 'error')
            return render_template('register.html')
        
        if User.query.filter_by(email=email).first():
            flash('Email already registered. Please use a different email.', 'error')
            return render_template('register.html')
        
        # Create new user (verified by default)
        user = User()
        user.username = username
        user.email = email
        user.first_name = first_name
        user.last_name = last_name
        user.phone = phone
        user.is_email_verified = True
        user.set_password(password)
        
        # Save user directly to database
        db.session.add(user)
        db.session.commit()
        
        flash('Registration successful! You can now log in.', 'success')
        return redirect(url_for('login'))
    
    return render_template('register.html')



@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        
        user = User.query.filter_by(username=username).first()
        
        if user and user.check_password(password):
            login_user(user)
            next_page = request.args.get('next')
            flash(f'Welcome back, {user.first_name or user.username}!', 'success')
            return redirect(next_page) if next_page else redirect(url_for('dashboard'))
        else:
            flash('Invalid username or password.', 'error')
    
    return render_template('login.html')

@app.route('/logout')
@login_required
def logout():
    logout_user()
    flash('You have been logged out successfully.', 'info')
    return redirect(url_for('index'))

@app.route('/dashboard')
@login_required
def dashboard():
    stats = current_user.get_stats()
    recent_transactions = Transaction.query.filter_by(user_id=current_user.id).order_by(Transaction.timestamp.desc()).limit(5).all()
    recent_alerts = FraudAlert.query.filter_by(user_id=current_user.id, is_read=False).order_by(FraudAlert.timestamp.desc()).limit(5).all()
    
    return render_template('dashboard.html', stats=stats, recent_transactions=recent_transactions, recent_alerts=recent_alerts)

@app.route('/profile', methods=['GET', 'POST'])
@login_required
def profile():
    if request.method == 'POST':
        current_user.first_name = request.form.get('first_name', current_user.first_name)
        current_user.last_name = request.form.get('last_name', current_user.last_name)
        current_user.phone = request.form.get('phone', current_user.phone)
        current_user.updated_at = datetime.utcnow()
        
        # Handle password change
        new_password = request.form.get('new_password')
        if new_password:
            current_password = request.form.get('current_password')
            if current_user.check_password(current_password):
                current_user.set_password(new_password)
                flash('Password updated successfully!', 'success')
            else:
                flash('Current password is incorrect.', 'error')
                return render_template('profile.html')
        
        db.session.commit()
        flash('Profile updated successfully!', 'success')
    
    return render_template('profile.html')

@app.route('/upi_validation', methods=['GET', 'POST'])
@login_required
def upi_validation():
    if request.method == 'POST':
        upi_id = request.form['upi_id'].strip()
        
        if not upi_id:
            flash('Please enter a UPI ID.', 'error')
            return render_template('upi_validation.html')
        
        # Validate UPI ID
        validation_result = upi_validator.validate_upi_id(upi_id)
        
        # Store validation in database
        validation = UPIValidation()
        validation.user_id = current_user.id
        validation.upi_id = upi_id
        validation.is_valid_format = validation_result.get('is_valid_format', False)
        validation.is_known_domain = validation_result.get('is_known_domain', False)
        validation.is_suspicious = validation_result.get('is_suspicious', False)
        validation.domain = validation_result.get('domain', '')
        validation.username = validation_result.get('username', '')
        validation.validation_result = str(validation_result)
        db.session.add(validation)
        
        # Create fraud alert if suspicious
        if validation_result.get('is_suspicious', False):
            alert = FraudAlert()
            alert.user_id = current_user.id
            alert.alert_type = 'upi_validation'
            alert.message = f'Suspicious UPI ID detected: {upi_id}'
            alert.severity = 'medium'
            db.session.add(alert)
        
        db.session.commit()
        
        return render_template('upi_validation.html', validation_result=validation_result, upi_id=upi_id)
    
    return render_template('upi_validation.html')

@app.route('/qr_validation', methods=['GET', 'POST'])
@login_required
def qr_validation():
    if request.method == 'POST':
        if 'qr_image' not in request.files:
            flash('Please select a QR code image.', 'error')
            return render_template('qr_validation.html')
        
        file = request.files['qr_image']
        if file.filename == '':
            flash('No file selected.', 'error')
            return render_template('qr_validation.html')
        
        if file and allowed_file(file.filename):
            filename = secure_filename(file.filename)
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            filename = f"{timestamp}_{filename}"
            filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)
            file.save(filepath)
            
            # Validate QR code
            with open(filepath, 'rb') as f:
                image_data = f.read()
            
            validation_result = qr_validator.validate_qr_code(image_data)
            
            # Store validation in database
            if validation_result['success'] and validation_result['results']:
                for result in validation_result['results']:
                    qr_validation = QRValidation()
                    qr_validation.user_id = current_user.id
                    qr_validation.filename = filename
                    qr_validation.qr_data = result.get('raw_data', '')
                    qr_validation.qr_type = result.get('type', '')
                    qr_validation.upi_id = result.get('upi_info', {}).get('pa', '') if result.get('upi_info') else ''
                    qr_validation.payee_name = result.get('upi_info', {}).get('pn', '') if result.get('upi_info') else ''
                    qr_validation.amount = float(result.get('upi_info', {}).get('am', 0)) if result.get('upi_info', {}).get('am') else None
                    qr_validation.is_fraud = result.get('is_fraud', False)
                    qr_validation.fraud_score = result.get('fraud_score', 0.0)
                    qr_validation.fraud_indicators = ', '.join(result.get('fraud_indicators', []))
                    qr_validation.validation_result = str(result)
                    db.session.add(qr_validation)
                    
                    # Create fraud alert if high risk
                    if result.get('is_fraud', False):
                        alert = FraudAlert()
                        alert.user_id = current_user.id
                        alert.alert_type = 'qr_validation'
                        alert.message = f'Fraudulent QR code detected: {result.get("fraud_level", "Unknown")} risk'
                        alert.severity = 'high'
                        db.session.add(alert)
            
            db.session.commit()
            
            return render_template('qr_validation.html', validation_result=validation_result, filename=filename)
        else:
            flash('Invalid file format. Please upload PNG, JPG, or JPEG files.', 'error')
    
    return render_template('qr_validation.html')

@app.route('/screenshot_validation', methods=['GET', 'POST'])
@login_required
def screenshot_validation():
    if request.method == 'POST':
        if 'screenshot' not in request.files:
            flash('Please select a screenshot.', 'error')
            return render_template('screenshot_validation.html')
        
        file = request.files['screenshot']
        if file.filename == '':
            flash('No file selected.', 'error')
            return render_template('screenshot_validation.html')
        
        if file and file.filename and allowed_file(file.filename):
            filename = secure_filename(file.filename)
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            filename = f"{timestamp}_{filename}"
            filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)
            file.save(filepath)
            
            # Process screenshot with OCR
            ocr_result = ocr_processor.process_screenshot(filepath)
            
            # Analyze for fraud
            fraud_analysis = fraud_detector.analyze_screenshot(ocr_result)
            
            # Store validation in database
            validation = ScreenshotValidation()
            validation.user_id = current_user.id
            validation.filename = filename
            validation.ocr_text = ocr_result.get('text', '')
            validation.extracted_amount = ocr_result.get('amount')
            validation.extracted_upi = ocr_result.get('upi_id', '')
            validation.is_fraud = fraud_analysis.get('is_fraud', False)
            validation.fraud_indicators = ', '.join(fraud_analysis.get('indicators', []))
            validation.confidence_score = fraud_analysis.get('confidence', 0.0)
            db.session.add(validation)
            
            # Create fraud alert if suspicious
            if fraud_analysis.get('is_fraud', False):
                alert = FraudAlert()
                alert.user_id = current_user.id
                alert.alert_type = 'screenshot'
                alert.message = f'Fraudulent screenshot detected: {fraud_analysis.get("risk_level", "Unknown")} risk'
                alert.severity = 'high' if fraud_analysis.get('confidence', 0) > 0.7 else 'medium'
                db.session.add(alert)
            
            db.session.commit()
            
            return render_template('screenshot_validation.html', 
                                 ocr_result=ocr_result, 
                                 fraud_analysis=fraud_analysis, 
                                 filename=filename)
        else:
            flash('Invalid file format. Please upload PNG, JPG, or JPEG files.', 'error')
    
    return render_template('screenshot_validation.html')

@app.route('/transaction_history')
@login_required
def transaction_history():
    page = request.args.get('page', 1, type=int)
    per_page = 20
    
    transactions = Transaction.query.filter_by(user_id=current_user.id)\
                                  .order_by(Transaction.timestamp.desc())\
                                  .paginate(page=page, per_page=per_page, error_out=False)
    
    upi_validations = UPIValidation.query.filter_by(user_id=current_user.id)\
                                        .order_by(UPIValidation.timestamp.desc())\
                                        .limit(10).all()
    
    screenshot_validations = ScreenshotValidation.query.filter_by(user_id=current_user.id)\
                                                      .order_by(ScreenshotValidation.timestamp.desc())\
                                                      .limit(10).all()
    
    qr_validations = QRValidation.query.filter_by(user_id=current_user.id)\
                                      .order_by(QRValidation.timestamp.desc())\
                                      .limit(10).all()
    
    return render_template('transaction_history.html', 
                         transactions=transactions,
                         upi_validations=upi_validations,
                         screenshot_validations=screenshot_validations,
                         qr_validations=qr_validations)

def allowed_file(filename):
    return '.' in filename and \
           filename.rsplit('.', 1)[1].lower() in {'png', 'jpg', 'jpeg', 'gif'}

# Error handlers
@app.errorhandler(404)
def not_found_error(error):
    return render_template('404.html'), 404

@app.errorhandler(500)
def internal_error(error):
    db.session.rollback()
    return render_template('500.html'), 500

# API endpoints for AJAX requests
@app.route('/api/mark_alert_read/<int:alert_id>', methods=['POST'])
@login_required
def mark_alert_read(alert_id):
    alert = FraudAlert.query.filter_by(id=alert_id, user_id=current_user.id).first()
    if alert:
        alert.is_read = True
        db.session.commit()
        return jsonify({'success': True})
    return jsonify({'success': False})

@app.route('/api/dashboard_stats')
@login_required
def dashboard_stats():
    stats = current_user.get_stats()
    return jsonify(stats)

# Database Administration Routes
@app.route('/admin/database')
@login_required
def database_admin():
    """Database administration panel"""
    # Get database information and statistics
    db_info = db_manager.get_database_info()
    user_analytics = db_manager.get_user_analytics()
    
    return render_template('database_admin.html', 
                         db_info=db_info, 
                         analytics=user_analytics)

@app.route('/admin/database/optimize', methods=['POST'])
@login_required
def optimize_database():
    """Create database indexes for better performance"""
    result = db_manager.create_database_indexes()
    
    if 'error' in result:
        flash(f'Database optimization failed: {result["error"]}', 'error')
    else:
        flash(f'Database optimized successfully! Created {result["indexes_created"]} indexes.', 'success')
    
    return redirect(url_for('database_admin'))

@app.route('/admin/database/cleanup', methods=['POST'])
@login_required
def cleanup_database():
    """Clean up old data from database"""
    days = request.form.get('days', 30, type=int)
    result = db_manager.cleanup_old_data(days)
    
    if 'error' in result:
        flash(f'Database cleanup failed: {result["error"]}', 'error')
    else:
        flash(f'Database cleaned up! Removed {result["cleaned_users"]} old users and {result["cleaned_tokens"]} expired tokens.', 'success')
    
    return redirect(url_for('database_admin'))

@app.route('/admin/database/backup/<int:user_id>')
@login_required
def backup_user_data(user_id):
    """Download user data backup"""
    backup_data = db_manager.backup_user_data(user_id)
    
    if 'error' in backup_data:
        flash(f'Backup failed: {backup_data["error"]}', 'error')
        return redirect(url_for('database_admin'))
    
    # Return JSON file for download
    response = app.response_class(
        response=json.dumps(backup_data, indent=2),
        status=200,
        mimetype='application/json'
    )
    response.headers["Content-Disposition"] = f"attachment; filename=user_backup_{user_id}.json"
    return response