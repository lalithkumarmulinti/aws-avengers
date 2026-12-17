import os
from datetime import datetime
from decimal import Decimal

# Flask configuration
SECRET_KEY = os.environ.get('SECRET_KEY', 'dev-secret-key-change-in-production')
DEBUG = os.environ.get('DEBUG', 'False').lower() == 'true'

# AWS Configuration
AWS_DEFAULT_REGION = os.environ.get('AWS_DEFAULT_REGION', 'ap-south-1')  # Mumbai
SNS_ALERT_TOPIC_ARN = os.environ.get('SNS_ALERT_TOPIC_ARN')  # Optional for dev

# Local development endpoint (set via --local, --localstack, or --endpoint=...)
DYNAMODB_ENDPOINT = os.environ.get('DYNAMODB_ENDPOINT')

# Compliance rules
SUSPICIOUS_THRESHOLD_INR = int(os.environ.get('SUSPICIOUS_THRESHOLD_INR', '50000'))

# Session configuration
PERMANENT_SESSION_LIFETIME = 3600  # 1 hour

# Date/time formats
DATETIME_FORMAT = '%Y-%m-%d %H:%M:%S'
ISO_FORMAT = '%Y-%m-%dT%H:%M:%SZ'

# Indian Rupee formatting
INR_FORMAT = '₹{:,.2f}'
INR_SYMBOL = '₹'

# Default values
DEFAULT_ACCOUNT_PREFIX = '1000'
MIN_BALANCE = Decimal('0.00')