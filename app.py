"""
CloudBank Analytics - Main Flask Application
A cloud-hosted banking data analytics and reporting system denominated in INR.

Features:
- User registration and login with password hashing
- Customer and analyst roles with route guards
- Deposits, withdrawals, and account-to-account transfers
- DynamoDB persistence with conditional checks for overdraft prevention
- Suspicious activity detection with SNS alerts
- Transaction history and compliance dashboard
- CSV export for statements and compliance reports
- Indian Rupee formatting via custom Jinja2 template filter
- Supports local development with DynamoDB Local or LocalStack
"""

import os
import logging
import sys
from functools import wraps

from decimal import Decimal
from datetime import datetime, timezone

from flask import (
    Flask, render_template, request, redirect, url_for,
    flash, session, abort, send_file
)
from flask_login import (
    LoginManager, UserMixin, login_user, logout_user,
    login_required, current_user
)
import boto3
import botocore.exceptions
from werkzeug.security import check_password_hash, generate_password_hash

# Parse command line arguments for local development
USE_LOCAL = '--local' in sys.argv
USE_LOCALSTACK = '--localstack' in sys.argv
CUSTOM_ENDPOINT = None

for arg in sys.argv:
    if arg.startswith('--endpoint='):
        CUSTOM_ENDPOINT = arg.split('=', 1)[1]

if CUSTOM_ENDPOINT:
    endpoint_url = CUSTOM_ENDPOINT
    print(f"[app] Using custom endpoint: {endpoint_url}")
elif USE_LOCALSTACK:
    endpoint_url = 'http://localhost:4566'
    print("[app] Using LocalStack endpoint: http://localhost:4566")
elif USE_LOCAL:
    endpoint_url = 'http://localhost:8000'
    print("[app] Using DynamoDB Local endpoint: http://localhost:8000")
else:
    endpoint_url = None
    print("[app] Using AWS production endpoint (ap-south-1)")

# Set endpoint for aws_services and banking_logic modules
os.environ['DYNAMODB_ENDPOINT'] = endpoint_url if endpoint_url else ''

from config import (
    SECRET_KEY, DEBUG, AWS_DEFAULT_REGION, SNS_ALERT_TOPIC_ARN,
    SUSPICIOUS_THRESHOLD_INR, INR_SYMBOL, INR_FORMAT
)
from aws_services import (
    get_user_table, get_transactions_table, init_tables,
    find_user_by_account, find_user_by_email, create_user,
    update_user_balance, record_transaction, check_recipient_exists,
    get_transaction_history, get_all_users
)
from banking_logic import (
    cmd_deposit, cmd_withdrawal, cmd_transfer,
    generate_account_number, validate_amount, validate_account_number,
    format_inr_amount, detect_suspicious_activity,
    calculate_new_balance
)
from banking_logic import (
    generate_account_number, validate_amount, validate_account_number,
    format_inr_amount, detect_suspicious_activity,
    calculate_new_balance
)

# Initialize Flask app
app = Flask(__name__)
app.config['SECRET_KEY'] = SECRET_KEY
app.config['DEBUG'] = DEBUG

# Setup logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Initialize Flask-Login
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'
login_manager.login_message_category = 'info'


@login_manager.user_loader
def load_user(user_id):
    """Load user from user ID for Flask-Login."""
    user = find_user_by_account(user_id)
    if user:
        return User(
            id=user['account_id'],
            full_name=user['full_name'],
            email=user['email'],
            role=user['role'],
            account_id=user['account_id']
        )
    return None


# --- User class for Flask-Login ---
class User(UserMixin):
    """User model for Flask-Login integration."""

    def __init__(self, id, full_name, email, role, account_id):
        self.id = id
        self.full_name = full_name
        self.email = email
        self.role = role
        self.account_id = account_id


# --- Route guards ---
def role_required(allowed_roles):
    """Decorator to restrict route access to specific roles.

    Args:
        allowed_roles: List or tuple of allowed role strings (e.g., ['customer', 'analyst'])

    Returns:
        Decorated function that checks user role before allowing access.
    """

    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            if not current_user.is_authenticated:
                return login_user(
                    None, login_url=url_for('login')
                ) if request.method == 'GET' else abort(401)

            if current_user.role not in allowed_roles:
                flash(
                    f'Access denied. Required roles: {", ".join(allowed_roles)}.',
                    'danger'
                )
                return redirect(url_for('dashboard'))

            return f(*args, **kwargs)

        return decorated_function

    return decorator


# --- Template filters ---
@app.template_filter('inr_format')
def inr_format_filter(amount):
    """Format a number as Indian Rupees (₹).

    Args:
        amount: Decimal, int, or float amount

    Returns:
        String formatted as '₹1,25,000.00'
    """
    if amount is None:
        return f'{INR_SYMBOL}0.00'
    try:
        if isinstance(amount, str):
            d = Decimal(amount)
        elif isinstance(amount, float):
            d = Decimal(str(amount))
        elif isinstance(amount, int):
            d = Decimal(str(amount))
        else:
            d = amount  # Already Decimal
        # Ensure two decimal places
        d = d.quantize(Decimal('0.01'))
        return format_inr_amount(d)
    except Exception:
        return f'{INR_SYMBOL}0.00'


@app.template_filter('inr_short')
def inr_short_filter(amount):
    """Short format for INR amounts in tooltips/charts.

    Args:
        amount: Decimal, int, or float amount

    Returns:
        String formatted as '₹1.25L' or '₹1.25Cr'
    """
    if amount is None:
        return f'{INR_SYMBOL}0'
    try:
        if isinstance(amount, str):
            d = Decimal(amount)
        elif isinstance(amount, float):
            d = Decimal(str(amount))
        elif isinstance(amount, int):
            d = Decimal(str(amount))
        else:
            d = amount
        d = d.quantize(Decimal('0.01'))

        # Indian numbering: convert to Lakhs/Crores
        amount_val = float(d)
        if amount_val >= 10000000:  # 1 Crore
            val_in_cr = amount_val / 10000000
            return f'{INR_SYMBOL}{val_in_cr:.2f}Cr'
        elif amount_val >= 100000:  # 1 Lakh
            val_in_lakh = amount_val / 100000
            return f'{INR_SYMBOL}{val_in_lakh:.2f}L'
        else:
            return format_inr_amount(d)
    except Exception:
        return f'{INR_SYMBOL}0'


# --- Authentication Routes ---

@app.route('/register', methods=['GET', 'POST'])
def register():
    """User registration route.

    GET: Display registration form.
    POST: Process registration - create user, generate account number, log in.

    Form fields:
        full_name: User's full name
        email: User's email address
        password: Plaintext password (hashed with generate_password_hash)
    """
    if request.method == 'GET':
        return render_template('register.html')

    # POST: Process registration
    full_name = request.form.get('full_name', '').strip()
    email = request.form.get('email', '').strip()
    password = request.form.get('password', '').strip()

    # Validation
    if not full_name or not email or not password:
        flash('All fields are required.', 'danger')
        return render_template('register.html'), 400

    # Check if email already registered
    existing_user = find_user_by_email(email)
    if existing_user:
        flash('Email address already registered.', 'danger')
        return render_template('register.html'), 400

    # Generate unique 10-digit account number
    account_number = generate_account_number()

    # Hash password
    password_hash = generate_password_hash(password)

    # Create user in DynamoDB
    user = create_user(
        account_id=account_number,
        full_name=full_name,
        email=email,
        password_hash=password_hash,
        role='customer'  # New users default to customer role
    )

    if not user:
        flash('Error creating user account. Please try again.', 'danger')
        return render_template('register.html'), 500

    # Log in the newly registered user
    user_obj = User(
        id=account_number,
        full_name=full_name,
        email=email,
        role='customer',
        account_id=account_number
    )
    login_user(user_obj)

    flash(
        f'Welcome to CloudBank Analytics, {full_name}! Your account number is: {account_number}',
        'success'
    )
    return redirect(url_for('dashboard'))


@app.route('/login', methods=['GET', 'POST'])
def login():
    """User login route.

    GET: Display login form.
    POST: Authenticate user - verify email and password, log in with role.

    If user is already authenticated, redirects to dashboard.
    """
    if current_user.is_authenticated:
        flash('You are already logged in.', 'info')
        return redirect(url_for('dashboard'))

    if request.method == 'GET':
        return render_template('login.html')

    # POST: Authenticate
    email = request.form.get('email', '').strip()
    password = request.form.get('password', '').strip()

    if not email or not password:
        flash('Email and password are required.', 'danger')
        return render_template('login.html'), 400

    # Find user by email
    user_item = find_user_by_email(email)
    if not user_item:
        flash('Invalid email or password.', 'danger')
        return render_template('login.html'), 400

    # Verify password
    if not check_password_hash(user_item['password_hash'], password):
        flash('Invalid email or password.', 'danger')
        return render_template('login.html'), 400

    # Log in user
    user_obj = User(
        id=user_item['account_id'],
        full_name=user_item['full_name'],
        email=user_item['email'],
        role=user_item['role'],
        account_id=user_item['account_id']
    )
    login_user(user_obj)

    # Flash role info
    flash(f'Welcome back, {user_item["full_name"]}! You are logged in as {user_item["role"]}.', 'success')

    # Redirect based on role - analysts go to compliance dashboard, customers to dashboard
    if user_item['role'] == 'analyst':
        return redirect(url_for('compliance_dashboard'))
    else:
        return redirect(url_for('dashboard'))


@app.route('/logout')
@login_required
def logout():
    """User logout route.

    Logs out the current user and redirects to login page.
    """
    logout_user()
    flash('You have been logged out.', 'info')
    return redirect(url_for('login'))


# --- Banking Routes ---

@app.route('/')
@login_required
def index():
    """Root route - redirect to dashboard based on user role."""
    if current_user.role == 'analyst':
        return redirect(url_for('compliance_dashboard'))
    return redirect(url_for('dashboard'))


@app.route('/dashboard')
@login_required
def dashboard():
    """Customer dashboard route.

    Features:
    - Live INR balance card
    - Quick action forms (Deposit, Withdraw, Transfer)
    - Searchable/filterable transaction history table
    - CSV export of statement

    Access: Customer role only (analysts redirected to compliance dashboard).
    """
    if current_user.role == 'analyst':
        flash('Analysts access the compliance dashboard.', 'info')
        return redirect(url_for('compliance_dashboard'))

    account_id = current_user.account_id
    user = find_user_by_account(account_id)

    # Get transaction history
    transactions = get_transaction_history(account_id, limit=20)

    # Calculate totals from transactions
    total_deposits = Decimal('0.00')
    total_withdrawals = Decimal('0.00')
    total_transfers_in = Decimal('0.00')
    total_transfers_out = Decimal('0.00')
    flagged_count = 0

    for tx in transactions:
        tx_type = tx.get('type', '')
        amount = Decimal(str(tx.get('amount', '0.00')))

        if tx_type == 'DEPOSIT':
            total_deposits += amount
        elif tx_type == 'WITHDRAWAL':
            total_withdrawals += amount
        elif tx_type == 'TRANSFER_IN':
            total_transfers_in += amount
        elif tx_type == 'TRANSFER_OUT':
            total_transfers_out += amount

        if tx.get('flagged', False):
            flagged_count += 1

    balance = Decimal(str(user['balance'])) if user else Decimal('0.00')

    return render_template(
        'dashboard.html',
        account_id=account_id,
        balance=balance,
        total_deposits=total_deposits,
        total_withdrawals=total_withdrawals,
        total_transfers_in=total_transfers_in,
        total_transfers_out=total_transfers_out,
        flagged_count=flagged_count,
        transactions=transactions,
        inr_format=inr_format_filter,
        inr_short=inr_short_filter,
        now=datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')
    )


@app.route('/deposit', methods=['POST'])
@login_required
def deposit():
    """Process a deposit transaction.

    Form fields:
        amount: Deposit amount as string
        description: Optional transaction description

    Redirects back to dashboard with flash message.
    """
    account_id = current_user.account_id
    amount_str = request.form.get('amount', '').strip()
    description = request.form.get('description', '').strip()

    if not amount_str:
        flash('Amount is required.', 'danger')
        return redirect(url_for('dashboard'))

    result = cmd_deposit(account_id, amount_str, description)

    if result['success']:
        new_balance = result['new_balance']
        tx_id = result['transaction_id']
        flagged = result['flagged']
        reason = result['reason']

        if flagged:
            flash(
                f'Deposit of {format_inr_amount(new_balance - Decimal(result.get("old_balance", "0")))} '
                f'processed. Transaction {tx_id} flagged: {reason}.',
                'warning'
            )
        else:
            flash(
                f'Deposit of {format_inr_amount(Decimal(amount_str))} '
                f'processed successfully. New balance: {format_inr_amount(new_balance)}.',
                'success'
            )
    else:
        flash(f'Deposit failed: {result["error"]}', 'danger')

    return redirect(url_for('dashboard'))


@app.route('/withdrawal', methods=['POST'])
@login_required
def withdrawal():
    """Process a withdrawal transaction.

    Form fields:
        amount: Withdrawal amount as string
        description: Optional transaction description

    Redirects back to dashboard with flash message.
    """
    account_id = current_user.account_id
    amount_str = request.form.get('amount', '').strip()
    description = request.form.get('description', '').strip()

    if not amount_str:
        flash('Amount is required.', 'danger')
        return redirect(url_for('dashboard'))

    result = cmd_withdrawal(account_id, amount_str, description)

    if result['success']:
        new_balance = result['new_balance']
        tx_id = result['transaction_id']
        flagged = result['flagged']
        reason = result['reason']

        if flagged:
            flash(
                f'Withdrawal of {format_inr_amount(Decimal(amount_str))} '
                f'processed. Transaction {tx_id} flagged: {reason}.',
                'warning'
            )
        else:
            flash(
                f'Withdrawal of {format_inr_amount(Decimal(amount_str))} '
                f'processed successfully. New balance: {format_inr_amount(new_balance)}.',
                'success'
            )
    else:
        flash(f'Withdrawal failed: {result["error"]}', 'danger')

    return redirect(url_for('dashboard'))


@app.route('/transfer', methods=['GET', 'POST'])
@login_required
def transfer():
    """Account-to-account transfer route.

    GET: Display transfer form with recipient lookup.
    POST: Process transfer from sender to recipient.

    Form fields:
        recipient_account: Recipient's 10-digit account number
        amount: Transfer amount as string
        description: Optional transaction description

    Access: Customer and analyst roles both allowed.
    """
    if request.method == 'GET':
        # Display transfer form - no account needed, just the form
        return render_template('transfer.html', inr_format=inr_format_filter)

    # POST: Process transfer
    recipient_account = request.form.get('recipient_account', '').strip()
    amount_str = request.form.get('amount', '').strip()
    description = request.form.get('description', '').strip()

    # Validation
    if not recipient_account:
        flash('Recipient account number is required.', 'danger')
        return redirect(url_for('transfer'))

    if not amount_str:
        flash('Transfer amount is required.', 'danger')
        return redirect(url_for('transfer'))

    # Check if sender is trying to transfer to themselves
    if recipient_account == current_user.account_id:
        flash('You cannot transfer funds to your own account.', 'danger')
        return redirect(url_for('transfer'))

    result = cmd_transfer(
        sender_account_id=current_user.account_id,
        recipient_account_id=recipient_account,
        amount_str=amount_str,
        description=description
    )

    if result['success']:
        sender_new_balance = result['sender_new_balance']
        recipient_new_balance = result['recipient_new_balance']
        tx_ids = result['transaction_ids']

        sender_msg = (
            f'Transfer of {format_inr_amount(Decimal(amount_str))} '
            f'to account {recipient_account} processed. '
            f'Your new balance: {format_inr_amount(sender_new_balance)}.'
        )

        # Check if recipient's balance was also updated
        if recipient_new_balance:
            recipient_msg = (
                f'Received transfer. Recipient account {recipient_account} '
                f'new balance: {format_inr_amount(recipient_new_balance)}.'
            )
            flash(f'{sender_msg} {recipient_msg}', 'success')
        else:
            flash(sender_msg, 'success')

        # Check for suspicious flags
        if tx_ids:
            # Check if any transactions were flagged
            # We'll just note it - detailed flagging checked in dashboard
            pass

    else:
        flash(f'Transfer failed: {result["error"]}', 'danger')

    return redirect(url_for('transfer'))


@app.route('/history')
@login_required
def history():
    """Transaction history route for customers.

    Features:
    - Searchable/filterable transaction history table
    - Filter by transaction type
    - CSV export of statement

    Access: Customer role only.
    """
    if current_user.role == 'analyst':
        flash('Analysts use the compliance dashboard for full history.', 'info')
        return redirect(url_for('compliance_dashboard'))

    account_id = current_user.account_id

    # Get filter parameters
    tx_type_filter = request.args.get('type', '')
    start_date = request.args.get('start_date', '')
    end_date = request.args.get('end_date', '')
    flagged_only = request.args.get('flagged', 'false').lower() == 'true'

    # Get transaction history
    transactions = get_transaction_history(account_id, limit=100)

    # Apply filters
    filtered_tx = []
    for tx in transactions:
        # Type filter
        if tx_type_filter and tx.get('type') != tx_type_filter:
            continue

        # Flagged filter
        if flagged_only and not tx.get('flagged', False):
            continue

        # Date range filter
        tx_timestamp = tx.get('timestamp', '')
        if start_date or end_date:
            try:
                from datetime import datetime
                tx_date = tx_timestamp[:10] if tx_timestamp else ''
                if start_date and tx_date < start_date:
                    continue
                if end_date and tx_date > end_date:
                    continue
            except (ValueError, TypeError):
                pass

        filtered_tx.append(tx)
    transactions = filtered_tx

    return render_template(
        'history.html',
        account_id=account_id,
        transactions=transactions,
        inr_format=inr_format_filter,
        inr_short=inr_short_filter,
        tx_type_filter=tx_type_filter,
        start_date=start_date,
        end_date=end_date,
        flagged_only=flagged_only,
        total_users=get_all_users()
    )


# --- Analyst/Compliance Routes ---

@app.route('/compliance-dashboard')
@login_required
@role_required('analyst')
def compliance_dashboard():
    """Analyst/Compliance dashboard route.

    Features:
    - KPI summary cards in INR (total deposits, total withdrawals,
      transfer volume, flagged transaction count)
    - Interactive charts (Chart.js via CDN) showing:
      * Transaction volume by type
      * Daily transaction trend
    - Filterable flagged/high-risk transactions table
    - CSV compliance report export
    - System-wide transaction monitoring

    Access: Analyst role only (403 for other roles).
    """
    account_id = current_user.account_id
    user = find_user_by_account(account_id)

    # Get all transactions for analytics
    all_transactions = get_transaction_history('', limit=500)  # Empty account_id gets all

    # Calculate KPIs
    total_deposits = Decimal('0.00')
    total_withdrawals = Decimal('0.00')
    total_transfers_in = Decimal('0.00')
    total_transfers_out = Decimal('0.00')
    flagged_count = 0
    total_flagged_amount = Decimal('0.00')

    type_counts = {
        'DEPOSIT': Decimal('0.00'),
        'WITHDRAWAL': Decimal('0.00'),
        'TRANSFER_IN': Decimal('0.00'),
        'TRANSFER_OUT': Decimal('0.00'),
    }

    # Daily trend - count transactions per day
    daily_counts = {}
    daily_amounts = {}

    for tx in all_transactions:
        tx_type = tx.get('type', '')
        amount = Decimal(str(tx.get('amount', '0.00')))
        timestamp = tx.get('timestamp', '')
        is_flagged = tx.get('flagged', False)
        flag_reason = tx.get('flag_reason', '')

        # KPI totals
        if tx_type == 'DEPOSIT':
            total_deposits += amount
            type_counts['DEPOSIT'] += amount
        elif tx_type == 'WITHDRAWAL':
            total_withdrawals += amount
            type_counts['WITHDRAWAL'] += amount
        elif tx_type == 'TRANSFER_IN':
            total_transfers_in += amount
            type_counts['TRANSFER_IN'] += amount
        elif tx_type == 'TRANSFER_OUT':
            total_transfers_out += amount
            type_counts['TRANSFER_OUT'] += amount

        # Flagged count
        if is_flagged:
            flagged_count += 1
            total_flagged_amount += amount

        # Daily trend
        if timestamp:
            try:
                day_key = timestamp[:10]  # YYYY-MM-DD
                daily_counts[day_key] = daily_counts.get(day_key, 0) + 1
                daily_amounts[day_key] = daily_amounts.get(day_key, Decimal('0.00')) + amount
            except (ValueError, TypeError):
                pass

    # Get flagged transactions
    flagged_transactions = []
    for tx in all_transactions:
        if tx.get('flagged', False):
            flagged_transactions.append(tx)

    # Sort by timestamp descending
    flagged_transactions.sort(key=lambda x: x.get('timestamp', ''), reverse=True)

    # Limit to last 50 flagged for table display
    flagged_table = flagged_transactions[:50]

    return render_template(
        'analytics.html',
        # KPI cards
        total_deposits=total_deposits,
        total_withdrawals=total_withdrawals,
        total_transfers_in=total_transfers_in,
        total_transfers_out=total_transfers_out,
        flagged_count=flagged_count,
        total_flagged_amount=total_flagged_amount,
        # Type counts for charts
        type_counts=type_counts,
        # Daily data for charts
        daily_counts=daily_counts,
        daily_amounts=daily_amounts,
        # Flagged table
        flagged_transactions=flagged_table,
        # User context
        user=user,
        inr_format=inr_format_filter,
        inr_short=inr_short_filter,
        SUSPICIOUS_THRESHOLD_INR=SUSPICIOUS_THRESHOLD_INR,
        now=datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')
    )


@app.route('/compliance/history')
@login_required
@role_required('analyst')
def compliance_history():
    """Analyst transaction history with advanced filtering.

    Features:
    - Filter by type, date range, flagged status
    - Search by account ID or description
    - CSV compliance report export

    Access: Analyst role only.
    """
    account_id = current_user.account_id

    # Get filter parameters
    tx_type_filter = request.args.get('type', '')
    start_date = request.args.get('start_date', '')
    end_date = request.args.get('end_date', '')
    flagged_only = request.args.get('flagged', 'false').lower() == 'true'
    search_query = request.args.get('search', '')

    # Get all transactions
    all_transactions = get_transaction_history('', limit=1000)

    # Apply filters
    filtered_tx = []
    for tx in all_transactions:
        # Type filter
        if tx_type_filter and tx.get('type') != tx_type_filter:
            continue

        # Flagged filter
        if flagged_only and not tx.get('flagged', False):
            continue

        # Date range filter
        tx_timestamp = tx.get('timestamp', '')
        if start_date or end_date:
            try:
                from datetime import datetime
                tx_date = tx_timestamp[:10] if tx_timestamp else ''
                if start_date and tx_date < start_date:
                    continue
                if end_date and tx_date > end_date:
                    continue
            except (ValueError, TypeError):
                pass

        # Search filter
        if search_query:
            search_lower = search_query.lower()
            account_matches = search_lower in tx.get('account_id', '').lower()
            type_matches = search_lower in tx.get('type', '').lower()
            desc_matches = search_lower in (tx.get('description') or '').lower()
            if not (account_matches or type_matches or desc_matches):
                continue

        filtered_tx.append(tx)
    all_transactions = filtered_tx

    # Sort by timestamp descending
    all_transactions.sort(key=lambda x: x.get('timestamp', ''), reverse=True)

    return render_template(
        'compliance_history.html',
        transactions=all_transactions,
        tx_type_filter=tx_type_filter,
        start_date=start_date,
        end_date=end_date,
        flagged_only=flagged_only,
        search_query=search_query,
        inr_format=inr_format_filter,
        SUSPICIOUS_THRESHOLD_INR=SUSPICIOUS_THRESHOLD_INR,
    )


# --- CSV Export Routes ---

@app.route('/export/csv/<export_type>')
@login_required
def export_csv(export_type):
    """CSV export route for statements and compliance reports.

    Args:
        export_type: 'statement' for customer statement or
                     'compliance' for compliance report

    Returns:
        CSV file download with appropriate headers.
    """
    import csv
    import io
    from flask import make_response

    account_id = current_user.account_id

    # Get transactions based on export type
    if export_type == 'statement':
        # Customer statement - their transactions only
        transactions = get_transaction_history(account_id, limit=1000)
    elif export_type == 'compliance':
        # Analyst compliance report - all flagged transactions
        transactions = []
        all_tx = get_transaction_history('', limit=2000)
        for tx in all_tx:
            if tx.get('flagged', False):
                transactions.append(tx)
        # Sort by timestamp descending
        transactions.sort(key=lambda x: x.get('timestamp', ''), reverse=True)
    else:
        flash('Invalid export type.', 'danger')
        return redirect(url_for('dashboard'))

    # Create CSV in memory
    output = io.StringIO()
    writer = csv.writer(output)

    if export_type == 'statement':
        writer.writerow([
            'Transaction ID',
            'Type',
            'Amount (INR)',
            'Timestamp',
            'Counterparty Account',
            'Description',
            'Flagged',
            'Flag Reason'
        ])
        for tx in transactions:
            writer.writerow([
                tx.get('transaction_id', ''),
                tx.get('type', ''),
                format_inr_amount(Decimal(str(tx.get('amount', '0.00')))),
                tx.get('timestamp', ''),
                tx.get('counterparty_account_id', '') or '',
                tx.get('description', '') or '',
                'Yes' if tx.get('flagged', False) else 'No',
                tx.get('flag_reason', '') or ''
            ])
    elif export_type == 'compliance':
        writer.writerow([
            'Transaction ID',
            'Account ID',
            'Type',
            'Amount (INR)',
            'Timestamp',
            'Flag Reason',
            'Days Since Flagged'
        ])
        from datetime import datetime, timezone as tz
        now = datetime.now(tz.utc)
        for tx in transactions:
            tx_timestamp = tx.get('timestamp', '')
            flag_reason = tx.get('flag_reason', '')
            days_flagged = 'N/A'
            if tx_timestamp:
                try:
                    tx_date = datetime.fromisoformat(
                        tx_timestamp.replace('+00:00', '')
                    )
                    delta = now - tx_date
                    days_flagged = str(delta.days)
                except (ValueError, TypeError):
                    days_flagged = 'N/A'

            writer.writerow([
                tx.get('transaction_id', ''),
                tx.get('account_id', ''),
                tx.get('type', ''),
                format_inr_amount(Decimal(str(tx.get('amount', '0.00')))),
                tx.get('timestamp', ''),
                flag_reason or '',
                days_flagged
            ])

    # Create response
    output.seek(0)
    filename = f'cloudbank_{export_type}_{account_id}_{datetime.now().strftime("%Y%m%d_%H%M%S")}.csv'

    response = make_response(output.getvalue())
    response.headers['Content-Type'] = 'text/csv; charset=utf-8'
    response.headers['Content-Disposition'] = f'attachment; filename={filename}'

    return response


# --- Error handlers ---

@app.errorhandler(403)
def forbidden(e):
    """Handle 403 Forbidden errors."""
    flash('Access denied. You do not have permission to view this page.', 'danger')
    return redirect(url_for('login'))


@app.errorhandler(404)
def not_found(e):
    """Handle 404 Not Found errors."""
    return render_template('404.html'), 404


@app.errorhandler(500)
def internal_error(e):
    """Handle 500 Internal Server errors."""
    flash('An internal error occurred. Please try again later.', 'danger')
    return redirect(url_for('dashboard'))


# --- Create tables on first run ---

# Initialize DynamoDB tables when the app starts
# This is safe to call multiple times - it only creates tables if they don't exist
try:
    init_tables()
    logger.info("DynamoDB tables initialized successfully.")
except Exception as e:
    logger.error(f"Error initializing DynamoDB tables: {e}")


# --- Main ---

if __name__ == '__main__':
    # Initialize tables
    init_tables()
    # Run the app
    app.run(host='0.0.0.0', port=5000, debug=DEBUG)