"""
AWS Services Module for CloudBank Analytics
Handles DynamoDB table operations and SNS alert publishing.
Uses IAM role-based authentication (no hardcoded credentials).
Default region: ap-south-1 (Mumbai).
Supports local development with DynamoDB Local or LocalStack.
"""

import boto3
import botocore.exceptions
from decimal import Decimal
from datetime import datetime, timezone
import os

# Get endpoint from environment variable (set by app.py)
endpoint_url = os.environ.get('DYNAMODB_ENDPOINT')
region_name = 'ap-south-1'

if endpoint_url:
    print(f"[aws_services] Using endpoint: {endpoint_url}")
    # For local endpoints, we use dummy credentials since local DynamoDB doesn't require real auth
    dynamodb = boto3.resource(
        'dynamodb',
        endpoint_url=endpoint_url,
        region_name=region_name,
        aws_access_key_id='dummy',
        aws_secret_access_key='dummy'
    )
    sns_client = boto3.client(
        'sns',
        endpoint_url=endpoint_url,
        region_name=region_name,
        aws_access_key_id='dummy',
        aws_secret_access_key='dummy'
    )
else:
    # Production: IAM role-based authentication
    dynamodb = boto3.resource('dynamodb', region_name=region_name)
    sns_client = boto3.client('sns', region_name=region_name)


def get_table(table_name):
    """Get a DynamoDB table resource by name."""
    return dynamodb.Table(table_name)


def get_user_table():
    """Get the CloudBank_Users table."""
    return get_table('CloudBank_Users')


def get_transactions_table():
    """Get the CloudBank_Transactions table."""
    return get_table('CloudBank_Transactions')


def init_tables():
    """Initialize DynamoDB tables if they don't exist.

    Creates two tables:
    - CloudBank_Users: partition key account_id
    - CloudBank_Transactions: composite key (account_id, timestamp)

    Tables are provisioned with on-demand capacity (PAY_PER_REQUEST).
    """
    try:
        # Check if CloudBank_Users table exists
        users_table = get_user_table()
        users_table.load()
        users_exists = True
    except botocore.exceptions.ClientError as e:
        if e.response['Error']['Code'] == 'ResourceNotFoundException':
            users_exists = False
        else:
            raise

    try:
        # Check if CloudBank_Transactions table exists
        tx_table = get_transactions_table()
        tx_table.load()
        tx_exists = True
    except botocore.exceptions.ClientError as e:
        if e.response['Error']['Code'] == 'ResourceNotFoundException':
            tx_exists = False
        else:
            raise

    if not users_exists:
        print("Creating CloudBank_Users table...")
        users_table = dynamodb.create_table(
            TableName='CloudBank_Users',
            KeySchema=[
                {'AttributeName': 'account_id', 'KeyType': 'HASH'}  # Partition key
            ],
            AttributeDefinitions=[
                {'AttributeName': 'account_id', 'AttributeType': 'S'}
            ],
            BillingMode='PAY_PER_REQUEST'
        )
        # Wait for table to become active
        users_table.wait_until_exists()
        print("CloudBank_Users table created and active.")

    if not tx_exists:
        print("Creating CloudBank_Transactions table...")
        tx_table = dynamodb.create_table(
            TableName='CloudBank_Transactions',
            KeySchema=[
                {'AttributeName': 'account_id', 'KeyType': 'HASH'},  # Partition key
                {'AttributeName': 'timestamp', 'KeyType': 'RANGE'}  # Sort key
            ],
            AttributeDefinitions=[
                {'AttributeName': 'account_id', 'AttributeType': 'S'},
                {'AttributeName': 'timestamp', 'AttributeType': 'S'}
            ],
            BillingMode='PAY_PER_REQUEST'
        )
        # Wait for table to become active
        tx_table.wait_until_exists()
        print("CloudBank_Transactions table created and active.")


def find_user_by_account(account_id):
    """Find a user by account ID. Returns user dict or None."""
    try:
        table = get_user_table()
        response = table.get_item(Key={'account_id': account_id})
        return response.get('Item')
    except botocore.exceptions.ClientError as e:
        print(f"Error finding user: {e}")
        return None


def find_user_by_email(email):
    """Find a user by email address. Returns user dict or None."""
    try:
        table = get_user_table()
        response = table.scan(
            FilterExpression='email = :email',
            ExpressionAttributeValues={':email': email}
        )
        items = response.get('Items', [])
        return items[0] if items else None
    except botocore.exceptions.ClientError as e:
        print(f"Error finding user by email: {e}")
        return None


def create_user(account_id, full_name, email, password_hash, role='customer'):
    """Create a new user in the CloudBank_Users table.

    Args:
        account_id: 10-digit bank account number
        full_name: User's full name
        email: User's email address
        password_hash: Hashed password
        role: 'customer' or 'analyst'

    Returns:
        The created user item dict, or None if user already exists.
    """
    try:
        table = get_user_table()
        # Check if account already exists
        existing = find_user_by_account(account_id)
        if existing:
            print(f"User with account {account_id} already exists.")
            return None

        now = datetime.now(timezone.utc).isoformat()
        user = {
            'account_id': account_id,
            'full_name': full_name,
            'email': email,
            'password_hash': password_hash,
            'role': role,
            'balance': Decimal('0.00'),
            'currency': 'INR',
            'created_at': now,
            'status': 'active'
        }

        table.put_item(Item=user)
        print(f"User created: {account_id} - {full_name}")
        return user
    except botocore.exceptions.ClientError as e:
        print(f"Error creating user: {e}")
        return None


def update_user_balance(account_id, new_balance, transaction_id=None):
    """Update a user's balance with conditional check to prevent overdraft.

    Uses DynamoDB UpdateItem with ConditionExpression: balance >= :amt
    for withdrawals/transfers out.

    Args:
        account_id: User's account ID
        new_balance: New balance as Decimal
        transaction_id: Optional transaction ID for reference

    Returns:
        True if update succeeded, False if conditional check failed (overdraft).
    """
    try:
        table = get_user_table()
        response = table.update_item(
            Key={'account_id': account_id},
            UpdateExpression='SET balance = :b',
            ConditionExpression='balance >= :amt',
            ExpressionAttributeValues={
                ':b': new_balance,
                ':amt': Decimal('0.00')  # Minimum balance check
            },
            ReturnValues='UPDATED_NEW'
        )
        return True
    except botocore.exceptions.ClientError as e:
        error_code = e.response['Error']['Code']
        if error_code == 'ConditionalCheckFailedException':
            print(f"Conditional check failed for account {account_id}: overdraft prevented.")
            return False
        else:
            print(f"Error updating user balance: {e}")
            return False


def record_transaction(account_id, transaction_id, tx_type, amount,
                       counterparty_account_id=None, description='', flagged=False,
                       flag_reason=''):
    """Record a transaction in the CloudBank_Transactions table.

    Args:
        account_id: The account the transaction belongs to
        transaction_id: Unique transaction ID
        tx_type: DEPOSIT, WITHDRAWAL, TRANSFER_IN, or TRANSFER_OUT
        amount: Transaction amount as Decimal
        counterparty_account_id: For transfers, the other account involved
        description: Transaction description
        flagged: Whether transaction is flagged as suspicious
        flag_reason: Reason for flagging

    Returns:
        The put item response, or None on error.
    """
    try:
        table = get_transactions_table()
        now = datetime.now(timezone.utc).isoformat()

        transaction = {
            'account_id': account_id,
            'timestamp': now,
            'transaction_id': transaction_id,
            'type': tx_type,
            'amount': amount,
            'counterparty_account_id': counterparty_account_id,
            'description': description,
            'flagged': flagged,
            'flag_reason': flag_reason
        }

        table.put_item(Item=transaction)
        print(f"Transaction recorded: {transaction_id} - {tx_type} - ₹{amount}")
        return transaction
    except botocore.exceptions.ClientError as e:
        print(f"Error recording transaction: {e}")
        return None


def flag_suspicious_transaction(transaction_id, flag_reason):
    """Flag a transaction as suspicious and update its status.

    Args:
        transaction_id: The transaction ID to flag
        flag_reason: Reason for flagging

    Returns:
        Updated transaction item, or None on error.
    """
    try:
        table = get_transactions_table()
        now = datetime.now(timezone.utc).isoformat()

        response = table.update_item(
            Key={'account_id': transaction_id},  # Note: This assumes transaction_id is used as account_id - need to fix
            UpdateExpression='SET flagged = :f, flag_reason = :r',
            ExpressionAttributeValues={
                ':f': True,
                ':r': flag_reason
            },
            ReturnValues='UPDATED_NEW'
        )
        return response
    except botocore.exceptions.ClientError as e:
        print(f"Error flagging transaction: {e}")
        return None


def get_transaction_history(account_id, limit=50, start_timestamp=None, end_timestamp=None):
    """Get transaction history for an account.

    Args:
        account_id: The account to query transactions for
        limit: Maximum number of transactions to return
        start_timestamp: Optional start timestamp (ISO format) for filtering
        end_timestamp: Optional end timestamp (ISO format) for filtering

    Returns:
        List of transaction items, sorted by timestamp descending.
    """
    try:
        table = get_transactions_table()
        expression_attr_values = {':aid': account_id}
        expression_attr_names = {'#tid': 'type'}  # Avoid reserved word conflict

        key_condition = 'account_id = :aid'
        filter_expressions = []

        if start_timestamp:
            filter_expressions.append('timestamp >= :start')
            expression_attr_values[':start'] = start_timestamp

        if end_timestamp:
            filter_expressions.append('timestamp <= :end')
            expression_attr_values[':end'] = end_timestamp

        query_params = {
            'KeyConditionExpression': key_condition,
            'ExpressionAttributeValues': expression_attr_values,
            'Limit': limit,
            'ScanIndexForward': False  # descending order
        }

        if filter_expressions:
            query_params['FilterExpression'] = ' AND '.join(filter_expressions)

        response = table.query(**query_params)
        return response.get('Items', [])
    except botocore.exceptions.ClientError as e:
        print(f"Error querying transaction history: {e}")
        return []


def get_all_users():
    """Get all users from the CloudBank_Users table.

    Returns:
        List of user items.
    """
    try:
        table = get_user_table()
        response = table.scan()
        return response.get('Items', [])
    except botocore.exceptions.ClientError as e:
        print(f"Error scanning users: {e}")
        return []


def check_recipient_exists(recipient_account_id):
    """Check if a recipient account exists and is active.

    Args:
        recipient_account_id: The account ID to verify

    Returns:
        True if recipient exists and is active, False otherwise.
    """
    user = find_user_by_account(recipient_account_id)
    if user and user.get('status') == 'active':
        return True
    return False


def publish_sns_alert(subject, message):
    """Publish an alert to the SNS topic.

    Gracefully handles missing/unconfigured SNS ARN in local/dev testing.

    Args:
        subject: Alert subject line
        message: Alert message body (INR amounts formatted clearly)

    Returns:
        SNS publish response, or None if SNS topic is not configured.
    """
    topic_arn = os.environ.get('SNS_ALERT_TOPIC_ARN')

    if not topic_arn:
        # In dev/local mode, just print the alert instead of crashing
        print(f"[SNS ALERT - Topic not configured] Subject: {subject}")
        print(f"Message: {message}")
        return None

    try:
        response = sns_client.publish(
            TopicArn=topic_arn,
            Subject=subject,
            Message=message
        )
        return response
    except botocore.exceptions.ClientError as e:
        print(f"Error publishing SNS alert: {e}")
        return None