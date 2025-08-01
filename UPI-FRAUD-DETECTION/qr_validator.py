import cv2
import numpy as np
try:
    from pyzbar import pyzbar
    PYZBAR_AVAILABLE = True
except ImportError:
    PYZBAR_AVAILABLE = False
    print("Warning: pyzbar not available. QR code detection will be limited.")

from PIL import Image
import io
import re
from upi_validator import UPIValidator

class QRCodeValidator:
    def __init__(self):
        self.upi_validator = UPIValidator()
        
    def validate_qr_code(self, image_data):
        """
        Validate QR code from image data
        """
        try:
            # Convert image data to PIL Image
            image = Image.open(io.BytesIO(image_data))
            
            if not PYZBAR_AVAILABLE:
                return {
                    'success': False,
                    'error': 'QR code scanning library not available. Please install zbar system package.',
                    'results': []
                }
            
            # Convert PIL image to OpenCV format
            opencv_image = cv2.cvtColor(np.array(image), cv2.COLOR_RGB2BGR)
            
            # Decode QR codes
            qr_codes = pyzbar.decode(opencv_image)
            
            results = []
            for qr_code in qr_codes:
                try:
                    # Extract QR code data
                    qr_data = qr_code.data.decode('utf-8')
                    
                    # Analyze the QR code
                    analysis = self._analyze_qr_data(qr_data)
                    
                    results.append(analysis)
                    
                except Exception as e:
                    print(f"Error processing QR code: {e}")
                    continue
            
            return {
                'success': True,
                'results': results,
                'total_codes': len(qr_codes)
            }
            
        except Exception as e:
            return {
                'success': False,
                'error': str(e),
                'results': []
            }
    
    def _analyze_qr_data(self, qr_data):
        """
        Analyze QR code data for UPI information and fraud indicators
        """
        result = {
            'raw_data': qr_data,
            'type': 'unknown',
            'upi_info': None,
            'is_fraud': False,
            'fraud_score': 0.0,
            'fraud_indicators': [],
            'fraud_level': 'Low'
        }
        
        # Check if it's a UPI QR code
        if self._is_upi_qr(qr_data):
            result['type'] = 'UPI'
            result['upi_info'] = self._parse_upi_data(qr_data)
            
            # Validate UPI information
            if result['upi_info'] and result['upi_info'].get('pa'):
                upi_validation = self.upi_validator.validate_upi_id(result['upi_info']['pa'])
                result['upi_validation'] = upi_validation
                
                # Calculate fraud score based on UPI validation and other factors
                fraud_analysis = self._calculate_fraud_score(result)
                result.update(fraud_analysis)
        
        elif self._is_url_qr(qr_data):
            result['type'] = 'URL'
            # Check for suspicious URLs
            url_analysis = self._analyze_url(qr_data)
            result.update(url_analysis)
        
        elif self._is_text_qr(qr_data):
            result['type'] = 'TEXT'
            # Check for suspicious text patterns
            text_analysis = self._analyze_text(qr_data)
            result.update(text_analysis)
        
        return result
    
    def _is_upi_qr(self, data):
        """Check if QR code contains UPI payment information"""
        upi_patterns = [
            r'upi://pay',
            r'pa=[\w\.-]+@[\w\.-]+',
            r'pn=',
            r'&am=',
            r'&cu=INR'
        ]
        
        return any(re.search(pattern, data, re.IGNORECASE) for pattern in upi_patterns)
    
    def _is_url_qr(self, data):
        """Check if QR code contains URL"""
        url_pattern = r'https?://|www\.'
        return bool(re.search(url_pattern, data, re.IGNORECASE))
    
    def _is_text_qr(self, data):
        """Check if QR code contains plain text"""
        return len(data) > 0 and not self._is_upi_qr(data) and not self._is_url_qr(data)
    
    def _parse_upi_data(self, upi_data):
        """Parse UPI QR code data"""
        upi_info = {}
        
        # Extract UPI parameters
        params = {
            'pa': r'pa=([\w\.-]+@[\w\.-]+)',  # Payee Address
            'pn': r'pn=([^&]+)',              # Payee Name
            'am': r'am=([\d.]+)',             # Amount
            'cu': r'cu=([A-Z]{3})',           # Currency
            'tn': r'tn=([^&]+)',              # Transaction Note
            'tr': r'tr=([^&]+)',              # Transaction Reference
            'url': r'url=([^&]+)',            # URL
            'mc': r'mc=([^&]+)',              # Merchant Code
            'tid': r'tid=([^&]+)',            # Transaction ID
        }
        
        for key, pattern in params.items():
            match = re.search(pattern, upi_data, re.IGNORECASE)
            if match:
                upi_info[key] = match.group(1)
        
        return upi_info
    
    def _calculate_fraud_score(self, result):
        """Calculate fraud score based on various indicators"""
        fraud_score = 0.0
        fraud_indicators = []
        
        upi_info = result.get('upi_info', {})
        upi_validation = result.get('upi_validation', {})
        
        # Check UPI validation results
        if upi_validation.get('is_suspicious'):
            fraud_score += 0.4
            fraud_indicators.extend(upi_validation.get('suspicious_indicators', []))
        
        # Check for suspicious amounts
        amount = upi_info.get('am')
        if amount:
            try:
                amount_val = float(amount)
                if amount_val == 1.0:  # Common fraud pattern
                    fraud_score += 0.3
                    fraud_indicators.append('Suspicious amount (₹1)')
                elif amount_val > 50000:  # High amount
                    fraud_score += 0.2
                    fraud_indicators.append('High amount transaction')
            except ValueError:
                fraud_score += 0.1
                fraud_indicators.append('Invalid amount format')
        
        # Check payee name
        payee_name = upi_info.get('pn', '')
        if payee_name:
            suspicious_names = ['test', 'fake', 'scam', 'fraud', 'money', 'cash']
            if any(name in payee_name.lower() for name in suspicious_names):
                fraud_score += 0.3
                fraud_indicators.append('Suspicious payee name')
        
        # Check for missing critical information
        if not upi_info.get('pn'):
            fraud_score += 0.2
            fraud_indicators.append('Missing payee name')
        
        # Determine fraud level
        if fraud_score >= 0.7:
            fraud_level = 'High'
            is_fraud = True
        elif fraud_score >= 0.4:
            fraud_level = 'Medium'
            is_fraud = True
        elif fraud_score >= 0.2:
            fraud_level = 'Low'
            is_fraud = False
        else:
            fraud_level = 'Very Low'
            is_fraud = False
        
        return {
            'fraud_score': min(fraud_score, 1.0),
            'fraud_indicators': fraud_indicators,
            'fraud_level': fraud_level,
            'is_fraud': is_fraud
        }
    
    def _analyze_url(self, url_data):
        """Analyze URL QR codes for suspicious patterns"""
        fraud_score = 0.0
        fraud_indicators = []
        
        # Check for suspicious URL patterns
        suspicious_domains = [
            'bit.ly', 'tinyurl.com', 'short.link', 't.co',
            'free', 'win', 'prize', 'offer', 'click'
        ]
        
        if any(domain in url_data.lower() for domain in suspicious_domains):
            fraud_score += 0.5
            fraud_indicators.append('Suspicious URL shortener or keywords')
        
        # Check for HTTP (non-secure)
        if url_data.startswith('http://'):
            fraud_score += 0.3
            fraud_indicators.append('Non-secure HTTP URL')
        
        return {
            'fraud_score': min(fraud_score, 1.0),
            'fraud_indicators': fraud_indicators,
            'fraud_level': 'High' if fraud_score >= 0.7 else 'Medium' if fraud_score >= 0.4 else 'Low',
            'is_fraud': fraud_score >= 0.5
        }
    
    def _analyze_text(self, text_data):
        """Analyze text QR codes for suspicious content"""
        fraud_score = 0.0
        fraud_indicators = []
        
        # Check for suspicious keywords
        suspicious_keywords = [
            'free money', 'instant cash', 'lottery', 'winner', 'congratulations',
            'click here', 'urgent', 'limited time', 'act now', 'guaranteed'
        ]
        
        if any(keyword in text_data.lower() for keyword in suspicious_keywords):
            fraud_score += 0.6
            fraud_indicators.append('Contains suspicious keywords')
        
        # Check for contact information requests
        if re.search(r'(phone|mobile|number|contact|call)', text_data, re.IGNORECASE):
            fraud_score += 0.3
            fraud_indicators.append('Requests contact information')
        
        return {
            'fraud_score': min(fraud_score, 1.0),
            'fraud_indicators': fraud_indicators,
            'fraud_level': 'High' if fraud_score >= 0.7 else 'Medium' if fraud_score >= 0.4 else 'Low',
            'is_fraud': fraud_score >= 0.5
        }