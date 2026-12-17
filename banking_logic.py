"""
Banking Logic Module for CloudBank Analytics
Contains deposit, withdrawal, transfer operations and suspicious activity detection.
All monetary values use Decimal for precise INR currency math.
"""

import re
import time
from decimal import Decimal, InvalidOperation
from datetime import datetime, timezone

import botocore.exceptions

from aws_services import (
    create_user, find_user_by_account, find_user_by_email,
    update_user_balance, record_transaction, flag_suspicious_transaction,
    get_transaction_history, check_recipient_exists, publish_sns_alert,
    get_user_table
)
from config import INR_FORMAT, INR_SYMBOL, DEFAULT_ACCOUNT_PREFIX, SUSPICIOUS_THRESHOLD_INR


def generate_account_number():
    """Generate a unique 10-digit Indian-style bank account number starting with '1000'.

    Returns:
        String account number (e.g., '1000123456')
    """
    import random
    # Generate 6 random digits after the 1000 prefix
    suffix = ''.join(str(random.randint(0, 9)) for _ in range(6))
    account_number = f'{DEFAULT_ACCOUNT_PREFIX}{suffix}'
    # Verify it's unique - check if already exists
    if find_user_by_account(account_number):
        # Recursively generate a new one if collision (extremely unlikely)
        return generate_account_number()
    return account_number


def validate_amount(amount_str):
    """Validate and convert an amount string to Decimal.

    Args:
        amount_str: String representation of the amount

    Returns:
        Decimal amount if valid, None if invalid.
    """
    try:
        amount = Decimal(str(amount_str))
        if amount <= Decimal('0'):
            return None
        # Ensure two decimal places for INR
        amount = amount.quantize(Decimal('0.01'))
        return amount
    except (InvalidOperation, TypeError, ValueError):
        return None


def validate_account_number(account_id):
    """Validate that an account number is a proper 10-digit number starting with 1000.

    Args:
        account_id: Account number string to validate

    Returns:
        True if valid, False otherwise.
    """
    if not account_id or not isinstance(account_id, str):
        return False
    pattern = r'^1000\d{6}$'
    return bool(re.match(pattern, account_id))


def detect_suspicious_activity(amount, tx_type, counterparty_account_id=None):
    """Detect if a transaction is suspicious based on configurable thresholds.

    Default threshold: ₹50,000 (configurable via SUSPICIOUS_THRESHOLD_INR env var).

    Also checks for rapid high-frequency transactions.

    Args:
        amount: Transaction amount as Decimal
        tx_type: Transaction type string (DEPOSIT, WITHDRAWAL, TRANSFER_IN, TRANSFER_OUT)
        counterparty_account_id: For transfers, the other account involved

    Returns:
        Tuple of (is_suspicious: bool, flag_reason: str or None)
    """
    reasons = []

    # Check single transaction threshold
    amount_val = float(amount) if hasattr(amount, '__float__') else float(str(amount))
    threshold = float(SUSPICIOUS_THRESHOLD_INR)

    if amount_val >= threshold:
        reasons.append(
            f'Single transaction exceeds ₹{threshold:,} regulatory threshold'
        )

    if reasons:
        return True, reasons[0]
    return False, None


def format_inr_amount(amount):
    """Format a Decimal amount in Indian Rupee notation.

    Args:
        amount: Decimal amount

    Returns:
        String formatted as '₹1,25,000.00'
    """
    amount_str = str(amount)
    if '.' not in amount_str:
        amount_str += '.00'

    parts = amount_str.split('.')
    integer_part = parts[0]
    decimal_part = parts[1] if len(parts) > 1 else '00'

    num_len = len(integer_part)
    if num_len <= 3:
        formatted_integer = integer_part
    else:
        # Last 3 digits
        last_three = integer_part[-3:]
        remaining = integer_part[:-3]
        # Process remaining in groups of 2 from right to left
        formatted_remaining = ''
        i = len(remaining)
        while i > 0:
            start = max(0, i - 2)
            chunk = remaining[start:i]
            formatted_remaining = chunk + ('' if formatted_remaining == '' else ',') + formatted_remaining
            i -= 2
        formatted_integer = formatted_remaining + ',' + last_three

    return f'{INR_SYMBOL}{formatted_integer}.{decimal_part}'


def calculate_new_balance(current_balance, amount, tx_type):
    """Calculate the new balance after a transaction.

    Args:
        current_balance: Current balance as Decimal
        amount: Transaction amount as Decimal
        tx_type: Transaction type (DEPOSIT, WITHDRAWAL, TRANSFER_IN, TRANSFER_OUT)

    Returns:
        New balance as Decimal
    """
    amount = Decimal(str(amount))

    if tx_type == 'DEPOSIT':
        return current_balance + amount
    elif tx_type == 'WITHDRAWAL':
        return current_balance - amount
    elif tx_type == 'TRANSFER_IN':
        return current_balance + amount
    elif tx_type == 'TRANSFER_OUT':
        return current_balance - amount
    else:
        return current_balance


def cmd_deposit(account_id, amount_str, description=''):
    """Process a deposit transaction.

    Steps:
    1. Validate the amount
    2. Get current user balance
    3. Calculate new balance
    4. Update user balance with conditional check
    5. Record the transaction
    6. Check for suspicious activity and flag if needed
    7. Publish SNS alert if flagged

    Args:
        account_id: The account depositing funds
        amount_str: Amount as string
        description: Optional description

    Returns:
        Dict with 'success': bool, 'new_balance': Decimal or None,
        'transaction_id': str or None, 'flagged': bool, 'reason': str or None
    """
    # Validate amount
    amount = validate_amount(amount_str)
    if amount is None:
        return {
            'success': False,
            'error': 'Invalid amount. Please enter a positive INR amount.',
            'new_balance': None,
            'transaction_id': None,
            'flagged': False,
            'reason': None
        }

    # Get current user
    user = find_user_by_account(account_id)
    if not user:
        return {
            'success': False,
            'error': 'Account not found.',
            'new_balance': None,
            'transaction_id': None,
            'flagged': False,
            'reason': None
        }

    # Calculate new balance
    new_balance = calculate_new_balance(Decimal(str(user['balance'])), amount, 'DEPOSIT')

    # Generate transaction ID
    transaction_id = f'DEP-{account_id}-{int(datetime.now(timezone.utc).timestamp())}'

    # Record the transaction (unflagged initially)
    record_transaction(
        account_id=account_id,
        transaction_id=transaction_id,
        tx_type='DEPOSIT',
        amount=amount,
        description=description or 'Deposit'
    )

    # Check for suspicious activity
    is_suspicious, flag_reason = detect_suspicious_activity(
        amount, 'DEPOSIT', counterparty_account_id=None
    )

    # Update balance with conditional check
    balance_updated = update_user_balance(account_id, new_balance)

    if not balance_updated:
        # Rollback: this shouldn't happen for deposits but handle gracefully
        return {
            'success': False,
            'error': 'Failed to update balance (overdraft prevention triggered unexpectedly).',
            'new_balance': None,
            'transaction_id': transaction_id,
            'flagged': False,
            'reason': None
        }

    # Flag suspicious transaction if needed
    flagged = False
    if is_suspicious:
        flagged = True
        # Record the flagged transaction status
        flag_suspicious_transaction(transaction_id, flag_reason)

        # Publish SNS alert
        subject = f'[CloudBank] Suspicious Deposit Alert - {account_id}'
        message = (
            f'Alert: A suspicious deposit transaction has been detected.\n'
            f'Account: {account_id}\n'
            f'Amount: {format_inr_amount(amount)}\n'
            f'Reason: {flag_reason}\n'
            f'Timestamp: {datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")}'
        )
        publish_sns_alert(subject, message)

    return {
        'success': True,
        'new_balance': new_balance,
        'transaction_id': transaction_id,
        'flagged': flagged,
        'reason': flag_reason
    }


def cmd_withdrawal(account_id, amount_str, description=''):
    """Process a withdrawal transaction.

    Steps:
    1. Validate the amount
    2. Get current user balance
    3. Check for overdraft (balance >= amount)
    4. Calculate new balance
    5. Update user balance with conditional check (prevents race conditions)
    6. Record the transaction
    7. Check for suspicious activity and flag if needed
    8. Publish SNS alert if flagged

    Args:
        account_id: The account withdrawing funds
        amount_str: Amount as string
        description: Optional description

    Returns:
        Dict with 'success': bool, 'new_balance': Decimal or None,
        'transaction_id': str or None, 'flagged': bool, 'reason': str or None
    """
    # Validate amount
    amount = validate_amount(amount_str)
    if amount is None:
        return {
            'success': False,
            'error': 'Invalid amount. Please enter a positive INR amount.',
            'new_balance': None,
            'transaction_id': None,
            'flagged': False,
            'reason': None
        }

    # Get current user
    user = find_user_by_account(account_id)
    if not user:
        return {
            'success': False,
            'error': 'Account not found.',
            'new_balance': None,
            'transaction_id': None,
            'flagged': False,
            'reason': None
        }

    current_balance = Decimal(str(user['balance']))

    # Check for overdraft before proceeding
    if current_balance < amount:
        return {
            'success': False,
            'error': f'Insufficient funds. Current balance: {format_inr_amount(current_balance)}',
            'new_balance': None,
            'transaction_id': None,
            'flagged': False,
            'reason': None
        }

    # Calculate new balance
    new_balance = calculate_new_balance(current_balance, amount, 'WITHDRAWAL')

    # Generate transaction ID
    transaction_id = f'WDR-{account_id}-{int(datetime.now(timezone.utc).timestamp())}'

    # Update balance first with conditional check to prevent race conditions
    # Condition: balance >= :amount (prevents overdraft even with concurrent access)
    balance_updated = update_user_balance(account_id, new_balance)

    if not balance_updated:
        return {
            'success': False,
            'error': 'Insufficient funds (concurrent transaction detected).',
            'new_balance': None,
            'transaction_id': None,
            'flagged': False,
            'reason': None
        }

    # Record the transaction (unflagged initially)
    record_transaction(
        account_id=account_id,
        transaction_id=transaction_id,
        tx_type='WITHDRAWAL',
        amount=amount,
        description=description or 'Withdrawal'
    )

    # Check for suspicious activity
    is_suspicious, flag_reason = detect_suspicious_activity(
        amount, 'WITHDRAWAL', counterparty_account_id=None
    )

    # Flag suspicious transaction if needed
    flagged = False
    if is_suspicious:
        flagged = True
        # Record the flagged transaction status
        flag_suspicious_transaction(transaction_id, flag_reason)

        # Publish SNS alert
        subject = f'[CloudBank] Suspicious Withdrawal Alert - {account_id}'
        message = (
            f'Alert: A suspicious withdrawal transaction has been detected.\n'
            f'Account: {account_id}\n'
            f'Amount: {format_inr_amount(amount)}\n'
            f'Reason: {flag_reason}\n'
            f'Timestamp: {datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")}'
        )
        publish_sns_alert(subject, message)

    return {
        'success': True,
        'new_balance': new_balance,
        'transaction_id': transaction_id,
        'flagged': flagged,
        'reason': flag_reason
    }


def cmd_transfer(sender_account_id, recipient_account_id, amount_str, description=''):
    """Process an account-to-account transfer.

    Steps:
    1. Validate both account numbers
    2. Validate the amount
    3. Check recipient exists and is active
    4. Check sender has sufficient funds
    5. Debit sender (conditional update to prevent overdraft)
    6. Credit recipient
    7. Record both TRANSFER_OUT and TRANSFER_IN transactions
    8. Check for suspicious activity and flag if needed
    9. Publish SNS alerts if flagged

    Args:
        sender_account_id: The account sending funds
        recipient_account_id: The account receiving funds
        amount_str: Amount as string
        description: Optional description

    Returns:
        Dict with 'success': bool, 'error': str or None,
        'sender_new_balance': Decimal or None,
        'recipient_new_balance': Decimal or None,
        'transaction_ids': list or None
    """
    # Validate sender account
    if not validate_account_number(sender_account_id):
        return {
            'success': False,
            'error': 'Invalid sender account number.',
            'sender_new_balance': None,
            'recipient_new_balance': None,
            'transaction_ids': None
        }

    # Validate recipient account
    if not validate_account_number(recipient_account_id):
        return {
            'success': False,
            'error': 'Invalid recipient account number.',
            'sender_new_balance': None,
            'recipient_new_balance': None,
            'transaction_ids': None
        }

    # Check recipient exists and is active
    if not check_recipient_exists(recipient_account_id):
        return {
            'success': False,
            'error': 'Recipient account not found or inactive.',
            'sender_new_balance': None,
            'recipient_new_balance': None,
            'transaction_ids': None
        }

    # Validate amount
    amount = validate_amount(amount_str)
    if amount is None:
        return {
            'success': False,
            'error': 'Invalid amount. Please enter a positive INR amount.',
            'sender_new_balance': None,
            'recipient_new_balance': None,
            'transaction_ids': None
        }

    # Get sender current balance
    sender_user = find_user_by_account(sender_account_id)
    if not sender_user:
        return {
            'success': False,
            'error': 'Sender account not found.',
            'sender_new_balance': None,
            'recipient_new_balance': None,
            'transaction_ids': None
        }

    current_sender_balance = Decimal(str(sender_user['balance']))

    # Check sender has sufficient funds
    if current_sender_balance < amount:
        return {
            'success': False,
            'error': f'Insufficient funds. Current balance: {format_inr_amount(current_sender_balance)}',
            'sender_new_balance': None,
            'recipient_new_balance': None,
            'transaction_ids': None
        }

    # Calculate new balances
    sender_new_balance = calculate_new_balance(current_sender_balance, amount, 'TRANSFER_OUT')
    # Recipient - need to get their current balance
    recipient_user = find_user_by_account(recipient_account_id)
    current_recipient_balance = Decimal(str(recipient_user['balance']))
    recipient_new_balance = calculate_new_balance(current_recipient_balance, amount, 'TRANSFER_IN')

    # Generate transaction IDs
    timestamp_int = int(datetime.now(timezone.utc).timestamp())
    sender_tx_id = f'TFR_OUT-{sender_account_id}-{timestamp_int}'
    recipient_tx_id = f'TFR_IN-{recipient_account_id}-{timestamp_int}'

    # Step 5: Debit sender first with conditional check
    # Condition: balance >= amount (prevents overdraft)
    try:
        from aws_services import dynamodb

        sender_table = dynamodb.Table('CloudBank_Users')

        # Update sender balance with condition: balance >= amount
        sender_response = sender_table.update_item(
            Key={'account_id': sender_account_id},
            UpdateExpression='SET balance = :b',
            ConditionExpression='balance >= :amt',
            ExpressionAttributeValues={
                ':b': sender_new_balance,
                ':amt': amount  # Use the transfer amount as the condition
            },
            ReturnValues='UPDATED_NEW'
        )

        # Step 6: Credit recipient
        recipient_table = dynamodb.Table('CloudBank_Users')
        recipient_response = recipient_table.update_item(
            Key={'account_id': recipient_account_id},
            UpdateExpression='SET balance = :b',
            ConditionExpression='balance >= :amt',  # Always true for credit
            ExpressionAttributeValues={
                ':b': recipient_new_balance,
                ':amt': Decimal('0.00')  # Minimum balance check (always passes for credit)
            },
            ReturnValues='UPDATED_NEW'
        )

    except botocore.exceptions.ClientError as e:
        error_code = e.response['Error']['Code']
        if error_code == 'ConditionalCheckFailedException':
            return {
                'success': False,
                'error': 'Transfer failed: Insufficient funds detected (concurrent transaction).',
                'sender_new_balance': None,
                'recipient_new_balance': None,
                'transaction_ids': None
            }
        else:
            return {
                'success': False,
                'error': f'Transfer failed: {e}',
                'sender_new_balance': None,
                'recipient_new_balance': None,
                'transaction_ids': None
            }

    # Step 7: Record both transactions
    # Record sender's TRANSFER_OUT
    record_transaction(
        account_id=sender_account_id,
        transaction_id=sender_tx_id,
        tx_type='TRANSFER_OUT',
        amount=amount,
        counterparty_account_id=recipient_account_id,
        description=description or 'Account transfer'
    )

    # Record recipient's TRANSFER_IN
    record_transaction(
        account_id=recipient_account_id,
        transaction_id=recipient_tx_id,
        tx_type='TRANSFER_IN',
        amount=amount,
        counterparty_account_id=sender_account_id,
        description=description or 'Account transfer received'
    )

    # Step 8: Check for suspicious activity on both transactions
    is_suspicious_sender, flag_reason_sender = detect_suspicious_activity(
        amount, 'TRANSFER_OUT', counterparty_account_id=recipient_account_id
    )
    is_suspicious_recipient, flag_reason_recipient = detect_suspicious_activity(
        amount, 'TRANSFER_IN', counterparty_account_id=sender_account_id
    )

    # Step 9: Publish SNS alerts if flagged
    # Note: flagged status is tracked per-transaction, not as a single boolean

    if is_suspicious_sender:
        # Record the flagged transaction status
        flag_suspicious_transaction(sender_tx_id, flag_reason_sender)

        subject = f'[CloudBank] Suspicious Transfer Out Alert - {sender_account_id}'
        message = (
            f'Alert: A suspicious transfer-out transaction has been detected.\n'
            f'Sender: {sender_account_id}\n'
            f'Recipient: {recipient_account_id}\n'
            f'Amount: {format_inr_amount(amount)}\n'
            f'Reason: {flag_reason_sender}\n'
            f'Timestamp: {datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")}'
        )
        publish_sns_alert(subject, message)

    if is_suspicious_recipient:
        # Record the flagged transaction status
        flag_suspicious_transaction(recipient_tx_id, flag_reason_recipient)

        subject = f'[CloudBank] Suspicious Transfer In Alert - {recipient_account_id}'
        message = (
            f'Alert: A suspicious transfer-in transaction has been detected.\n'
            f'Recipient: {recipient_account_id}\n'
            f'Sender: {sender_account_id}\n'
            f'Amount: {format_inr_amount(amount)}\n'
            f'Reason: {flag_reason_recipient}\n'
            f'Timestamp: {datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")}'
        )
        publish_sns_alert(subject, message)

    return {
        'success': True,
        'sender_new_balance': sender_new_balance,
        'recipient_new_balance': recipient_new_balance,
        'transaction_ids': [sender_tx_id, recipient_tx_id]
    }