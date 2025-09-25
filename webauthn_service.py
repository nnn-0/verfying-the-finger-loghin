"""
WebAuthn (Biometric Authentication) Service
Handles biometric credential registration, authentication, and attendance
"""

import base64
import json
import os
from datetime import datetime, date
from typing import Optional, Dict, Any, Tuple

from webauthn import generate_registration_options, verify_registration_response, generate_authentication_options, verify_authentication_response
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    UserVerificationRequirement,
    AttestationConveyancePreference,
    AuthenticatorAttachment,
    ResidentKeyRequirement,
    PublicKeyCredentialDescriptor,
    AuthenticationCredential,
    RegistrationCredential
)
from webauthn.helpers.cose import COSEAlgorithmIdentifier

from app import db
from models import User, BiometricCredential, Attendance, AttendancePhoto
import logging
import pytz
from flask import session

# Indian Standard Time
IST = pytz.timezone('Asia/Kolkata')

class WebAuthnService:
    def __init__(self):
        # Get the proper domain from environment
        replit_domain = os.environ.get('REPLIT_DOMAINS', 'localhost')
        if replit_domain != 'localhost':
            self.rp_id = replit_domain.split(',')[0]
            self.origin = f"https://{self.rp_id}"
        else:
            self.rp_id = 'localhost'
            self.origin = "http://localhost:5000"
        
        self.rp_name = "Smart Attendance System"
        
        logging.info(f"WebAuthn configured: rp_id={self.rp_id}, origin={self.origin}")
        
    def _generate_challenge(self, user_id: str) -> bytes:
        """Generate a secure random challenge"""
        challenge = os.urandom(32)
        # Store challenge in Flask session instead of memory
        if 'webauthn_challenges' not in session:
            session['webauthn_challenges'] = {}
        session['webauthn_challenges'][user_id] = self._bytes_to_base64(challenge)
        session.modified = True
        return challenge
    
    def _get_challenge(self, user_id: str) -> Optional[bytes]:
        """Retrieve and remove challenge for user"""
        if 'webauthn_challenges' not in session:
            return None
        challenge_b64 = session['webauthn_challenges'].pop(user_id, None)
        session.modified = True
        if challenge_b64:
            return self._base64_to_bytes(challenge_b64)
        return None
    
    def _base64_to_bytes(self, base64_string: str) -> bytes:
        """Convert base64url string to bytes"""
        # Add padding if necessary
        padding = '=' * ((4 - len(base64_string) % 4) % 4)
        return base64.urlsafe_b64decode(base64_string + padding)
    
    def _bytes_to_base64(self, data: bytes) -> str:
        """Convert bytes to base64url string"""
        return base64.urlsafe_b64encode(data).decode('utf-8').rstrip('=')
    
    def begin_registration(self, user_id: int) -> Dict[str, Any]:
        """Begin biometric registration process"""
        try:
            user = User.query.get(user_id)
            if not user:
                raise ValueError("User not found")
            
            # Check if user already has biometric credentials
            existing_credentials = BiometricCredential.query.filter_by(
                user_id=user_id, 
                is_active=True
            ).all()
            
            exclude_credentials = []
            for cred in existing_credentials:
                exclude_credentials.append(
                    PublicKeyCredentialDescriptor(
                        id=self._base64_to_bytes(cred.credential_id)
                    )
                )
            
            # Generate registration options
            options = generate_registration_options(
                rp_id=self.rp_id,
                rp_name=self.rp_name,
                user_id=str(user_id).encode('utf-8'),
                user_name=user.username,
                user_display_name=user.full_name or user.username,
                exclude_credentials=exclude_credentials,
                authenticator_selection=AuthenticatorSelectionCriteria(
                    authenticator_attachment=AuthenticatorAttachment.PLATFORM,
                    resident_key=ResidentKeyRequirement.PREFERRED,
                    user_verification=UserVerificationRequirement.REQUIRED,
                ),
                attestation=AttestationConveyancePreference.NONE,
                supported_pub_key_algs=[
                    COSEAlgorithmIdentifier.ECDSA_SHA_256,
                    COSEAlgorithmIdentifier.RSASSA_PKCS1_v1_5_SHA_256,
                ],
            )
            
            # Store challenge for verification in session
            if 'webauthn_challenges' not in session:
                session['webauthn_challenges'] = {}
            session['webauthn_challenges'][str(user_id)] = self._bytes_to_base64(options.challenge)
            session.modified = True
            
            # Convert to JSON-serializable format
            return {
                'challenge': self._bytes_to_base64(options.challenge),
                'rp': {'id': options.rp.id, 'name': options.rp.name},
                'user': {
                    'id': self._bytes_to_base64(options.user.id),
                    'name': options.user.name,
                    'displayName': options.user.display_name,
                },
                'pubKeyCredParams': [{'alg': param.alg, 'type': param.type} for param in options.pub_key_cred_params],
                'timeout': options.timeout,
                'excludeCredentials': [
                    {
                        'id': self._bytes_to_base64(cred.id),
                        'type': cred.type,
                        'transports': cred.transports,
                    }
                    for cred in (options.exclude_credentials or [])
                ],
                'authenticatorSelection': {
                    'authenticatorAttachment': options.authenticator_selection.authenticator_attachment if options.authenticator_selection else 'platform',
                    'residentKey': options.authenticator_selection.resident_key if options.authenticator_selection else 'preferred',
                    'userVerification': options.authenticator_selection.user_verification if options.authenticator_selection else 'required',
                },
                'attestation': options.attestation,
            }
            
        except Exception as e:
            logging.error(f"WebAuthn registration begin failed: {e}")
            raise
    
    def complete_registration(self, user_id: int, credential_data: Dict[str, Any]) -> bool:
        """Complete biometric registration process"""
        try:
            user = User.query.get(user_id)
            if not user:
                raise ValueError("User not found")
            
            # Get stored challenge from server-side flow
            challenge = self._get_challenge(str(user_id))
            if not challenge:
                raise ValueError("No challenge found for user")
            
            # Create RegistrationCredential object with proper response
            credential = RegistrationCredential(
                id=credential_data['id'],
                raw_id=self._base64_to_bytes(credential_data['rawId']),
                response=credential_data['response'],
                type=credential_data['type']
            )
            
            # Decode the response data
            credential.response.attestation_object = self._base64_to_bytes(credential_data['response']['attestationObject'])
            credential.response.client_data_json = self._base64_to_bytes(credential_data['response']['clientDataJSON'])
            
            # Verify registration
            verification = verify_registration_response(
                credential=credential,
                expected_challenge=challenge,
                expected_origin=self.origin,
                expected_rp_id=self.rp_id,
            )
            
            if not verification:
                raise ValueError("Registration verification failed")
            
            # Store credential in database only after successful verification
            biometric_credential = BiometricCredential()
            biometric_credential.user_id = user_id
            biometric_credential.credential_id = self._bytes_to_base64(verification.credential_id)
            biometric_credential.public_key = self._bytes_to_base64(verification.credential_public_key)
            biometric_credential.sign_count = verification.sign_count
            biometric_credential.device_type = 'platform'
            biometric_credential.aaguid = str(verification.aaguid) if verification.aaguid else None
            biometric_credential.is_active = True
            
            db.session.add(biometric_credential)
            db.session.commit()
            
            logging.info(f"Biometric credential registered for user {user.username}")
            return True
            
        except Exception as e:
            logging.error(f"WebAuthn registration complete failed: {e}")
            db.session.rollback()
            raise
    
    def begin_authentication(self, username: Optional[str] = None) -> Dict[str, Any]:
        """Begin biometric authentication process"""
        try:
            allow_credentials = []
            
            if username:
                # User-specific authentication
                user = User.query.filter_by(username=username).first()
                if user:
                    credentials = BiometricCredential.query.filter_by(
                        user_id=user.id, 
                        is_active=True
                    ).all()
                    
                    for cred in credentials:
                        allow_credentials.append(
                            PublicKeyCredentialDescriptor(
                                id=self._base64_to_bytes(cred.credential_id)
                            )
                        )
                    
                    challenge = self._generate_challenge(str(user.id))
                else:
                    challenge = self._generate_challenge("unknown")
            else:
                # Usernameless authentication - use discoverable credentials
                # Don't specify allowCredentials to let the authenticator choose
                allow_credentials = None
                challenge = self._generate_challenge("usernameless")
            
            # Generate authentication options
            options = generate_authentication_options(
                rp_id=self.rp_id,
                challenge=challenge,
                allow_credentials=allow_credentials,  # None for usernameless, specific credentials for username-based
                user_verification=UserVerificationRequirement.REQUIRED,
                timeout=60000,  # 60 seconds timeout
            )
            
            # Convert to JSON-serializable format
            return {
                'challenge': self._bytes_to_base64(options.challenge),
                'timeout': options.timeout,
                'rpId': options.rp_id,
                'allowCredentials': [
                    {
                        'id': self._bytes_to_base64(cred.id),
                        'type': cred.type,
                        'transports': cred.transports,
                    }
                    for cred in (options.allow_credentials or [])
                ],
                'userVerification': options.user_verification,
            }
            
        except Exception as e:
            logging.error(f"WebAuthn authentication begin failed: {e}")
            raise
    
    def complete_authentication(self, credential_data: Dict[str, Any]) -> Tuple[bool, Optional[User]]:
        """Complete biometric authentication process"""
        try:
            # Find credential in database
            credential_id = credential_data['id']
            biometric_cred = BiometricCredential.query.filter_by(
                credential_id=credential_id,
                is_active=True
            ).first()
            
            if not biometric_cred:
                raise ValueError("Credential not found")
            
            user = biometric_cred.user
            
            # Get stored challenge
            challenge = self._get_challenge(str(user.id))
            if not challenge:
                # Try usernameless challenge
                challenge = self._get_challenge("usernameless")
            
            if not challenge:
                raise ValueError("No challenge found")
            
            # Create AuthenticationCredential object with proper response
            credential = AuthenticationCredential(
                id=credential_data['id'],
                raw_id=self._base64_to_bytes(credential_data['rawId']),
                response=credential_data['response'],
                type=credential_data['type']
            )
            
            # Decode the response data
            credential.response.authenticator_data = self._base64_to_bytes(credential_data['response']['authenticatorData'])
            credential.response.client_data_json = self._base64_to_bytes(credential_data['response']['clientDataJSON'])
            credential.response.signature = self._base64_to_bytes(credential_data['response']['signature'])
            
            # Verify authentication
            verification = verify_authentication_response(
                credential=credential,
                expected_challenge=challenge,
                expected_origin=self.origin,
                expected_rp_id=self.rp_id,
                credential_public_key=self._base64_to_bytes(biometric_cred.public_key),
                credential_current_sign_count=biometric_cred.sign_count,
            )
            
            if not verification:
                raise ValueError("Authentication verification failed")
            
            # Update sign count
            biometric_cred.sign_count = verification.new_sign_count
            biometric_cred.last_used = datetime.now()
            db.session.commit()
            
            logging.info(f"Biometric authentication successful for user {user.username}")
            return True, user
            
        except Exception as e:
            logging.error(f"WebAuthn authentication complete failed: {e}")
            return False, None
    
    def mark_attendance_with_biometric(self, user_id: int, credential_data: Dict[str, Any], photo_data: str) -> Tuple[bool, str]:
        """Mark attendance using biometric verification and photo"""
        try:
            # Verify biometric authentication
            verified, user = self.complete_authentication(credential_data)
            
            if not verified or not user or user.id != user_id:
                raise ValueError("Biometric verification failed")
            
            # Check attendance time windows
            now_ist = datetime.now(IST)
            today = now_ist.date()
            current_time = now_ist.time()
            
            from routes import MORNING_START_TIME, MORNING_END_TIME, EVENING_START_TIME, EVENING_END_TIME, get_current_session
            
            current_session = get_current_session()
            if not current_session:
                raise ValueError("Attendance can only be marked during allowed time windows")
            
            # Check if attendance already marked for this session
            existing_attendance = Attendance.query.filter_by(
                user_id=user_id,
                date=today,
                session=current_session
            ).first()
            
            if existing_attendance:
                raise ValueError(f"Attendance already marked for {current_session} session")
            
            # Save photo
            photo_filename = f"attendance_{user_id}_{today}_{current_session}_{now_ist.strftime('%H%M%S')}.jpg"
            photo_path = os.path.join('static', 'attendance_photos', photo_filename)
            
            # Create directory if it doesn't exist
            os.makedirs(os.path.dirname(photo_path), exist_ok=True)
            
            # Save base64 photo data
            if photo_data.startswith('data:image'):
                photo_data = photo_data.split(',')[1]
            
            with open(photo_path, 'wb') as f:
                f.write(base64.b64decode(photo_data))
            
            # Create attendance record
            attendance = Attendance()
            attendance.user_id = user_id
            attendance.date = today
            attendance.session = current_session
            attendance.status = 'present'
            attendance.biometric_confidence = 100.0  # Biometric is 100% confident
            
            db.session.add(attendance)
            db.session.flush()  # Get attendance ID
            
            # Create photo record
            attendance_photo = AttendancePhoto()
            attendance_photo.attendance_id = attendance.id
            attendance_photo.photo_filename = photo_filename
            attendance_photo.verification_method = 'biometric'
            
            db.session.add(attendance_photo)
            db.session.commit()
            
            logging.info(f"Biometric attendance marked for user {user.username} - {current_session} session")
            return True, current_session
            
        except Exception as e:
            logging.error(f"Biometric attendance marking failed: {e}")
            db.session.rollback()
            raise

# Create global service instance
webauthn_service = WebAuthnService()