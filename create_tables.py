"""
CloudBank Analytics - DynamoDB Tables Creation Script

This script creates the required DynamoDB tables for the CloudBank Analytics application:
- CloudBank_Users: User account information
- CloudBank_Transactions: Transaction history

Usage:
    python create_tables.py                    # Production (AWS)
    python create_tables.py --local            # Local DynamoDB (DynamoDB Local on port 8000)
    python create_tables.py --localstack       # LocalStack (port 4566)
    python create_tables.py --endpoint http://localhost:8000  # Custom endpoint

The script uses IAM role-based authentication for production AWS.
For local development, it can connect to DynamoDB Local or LocalStack.
It creates tables with on-demand billing mode (PAY_PER_REQUEST).

Note: This script should be run once during initial setup. Running it again is safe
- it will not overwrite existing tables or cause errors if tables already exist.
"""

import boto3
import botocore.exceptions
from datetime import datetime
import os
import sys

# Parse command line arguments for local development
USE_LOCAL = '--local' in sys.argv
USE_LOCALSTACK = '--localstack' in sys.argv
CUSTOM_ENDPOINT = None

for arg in sys.argv:
    if arg.startswith('--endpoint='):
        CUSTOM_ENDPOINT = arg.split('=', 1)[1]

# Determine DynamoDB connection settings
if CUSTOM_ENDPOINT:
    endpoint_url = CUSTOM_ENDPOINT
    region_name = 'ap-south-1'
    print(f"Using custom endpoint: {endpoint_url}")
elif USE_LOCALSTACK:
    endpoint_url = 'http://localhost:4566'
    region_name = 'ap-south-1'
    print("Using LocalStack endpoint: http://localhost:4566")
elif USE_LOCAL:
    endpoint_url = 'http://localhost:8000'
    region_name = 'ap-south-1'
    print("Using DynamoDB Local endpoint: http://localhost:8000")
else:
    endpoint_url = None
    region_name = 'ap-south-1'
    print("Using AWS production endpoint (ap-south-1)")

# Initialize DynamoDB client
# For local endpoints, we use dummy credentials since local DynamoDB doesn't require real auth
if endpoint_url:
    dynamodb = boto3.resource(
        'dynamodb',
        endpoint_url=endpoint_url,
        region_name=region_name,
        aws_access_key_id='dummy',
        aws_secret_access_key='dummy'
    )
    client = boto3.client(
        'dynamodb',
        endpoint_url=endpoint_url,
        region_name=region_name,
        aws_access_key_id='dummy',
        aws_secret_access_key='dummy'
    )
else:
    # Production: IAM role-based authentication
    dynamodb = boto3.resource('dynamodb', region_name=region_name)
    client = boto3.client('dynamodb', region_name=region_name)


def table_exists(table_name):
    """Check if a DynamoDB table exists.

    Args:
        table_name: Name of the table to check

    Returns:
        True if table exists, False otherwise.
    """
    try:
        client.describe_table(TableName=table_name)
        return True
    except botocore.exceptions.ClientError as e:
        if e.response['Error']['Code'] == 'ResourceNotFoundException':
            return False
        raise


def create_users_table():
    """Create the CloudBank_Users table.

    Table schema:
    - Partition key: account_id (String, 10-digit bank account number)
    - Attributes: account_id, full_name, email, password_hash, role, balance, currency, created_at, status

    Billing mode: PAY_PER_REQUEST (on-demand)
    """
    print(f"Creating CloudBank_Users table...")

    table = dynamodb.create_table(
        TableName='CloudBank_Users',
        KeySchema=[
            {
                'AttributeName': 'account_id',
                'KeyType': 'HASH'  # Partition key
            }
        ],
        AttributeDefinitions=[
            {
                'AttributeName': 'account_id',
                'AttributeType': 'S'  # String type
            }
        ],
        BillingMode='PAY_PER_REQUEST',
        SSESpecification={
            'Enabled': True,
            'SSEType': 'KMS'
        }
    )

    # Wait for table to become active
    print("Waiting for CloudBank_Users table to become active...")
    table.wait_until_exists()
    print("CloudBank_Users table is now active.")

    # Add a description tag
    try:
        client.tag_resource(
            ResourceArn=table.table_arn,
            Tags=[
                {'Key': 'Project', 'Value': 'CloudBank-Analytics'},
                {'Key': 'Environment', 'Value': 'Development'},
                {'Key': 'CreatedBy', 'Value': 'SetupScript'}
            ]
        )
        print("Tags added to CloudBank_Users table.")
    except Exception as e:
        print(f"Note: Could not add tags: {e}")

    return table


def create_transactions_table():
    """Create the CloudBank_Transactions table.

    Table schema:
    - Partition key: account_id (String)
    - Sort key: timestamp (String, ISO-8601 UTC format)
    - Attributes: account_id, timestamp, transaction_id, type, amount, counterparty_account_id,
                   description, flagged, flag_reason

    Billing mode: PAY_PER_REQUEST (on-demand)
    """
    print(f"Creating CloudBank_Transactions table...")

    table = dynamodb.create_table(
        TableName='CloudBank_Transactions',
        KeySchema=[
            {
                'AttributeName': 'account_id',
                'KeyType': 'HASH'  # Partition key
            },
            {
                'AttributeName': 'timestamp',
                'KeyType': 'RANGE'  # Sort key
            }
        ],
        AttributeDefinitions=[
            {
                'AttributeName': 'account_id',
                'AttributeType': 'S'
            },
            {
                'AttributeName': 'timestamp',
                'AttributeType': 'S'
            }
        ],
        BillingMode='PAY_PER_REQUEST',
        SSESpecification={
            'Enabled': True,
            'SSEType': 'KMS'
        }
    )

    # Wait for table to become active
    print("Waiting for CloudBank_Transactions table to become active...")
    table.wait_until_exists()
    print("CloudBank_Transactions table is now active.")

    # Add a description tag
    try:
        client.tag_resource(
            ResourceArn=table.table_arn,
            Tags=[
                {'Key': 'Project', 'Value': 'CloudBank-Analytics'},
                {'Key': 'Environment', 'Value': 'Development'},
                {'Key': 'CreatedBy', 'Value': 'SetupScript'}
            ]
        )
        print("Tags added to CloudBank_Transactions table.")
    except Exception as e:
        print(f"Note: Could not add tags: {e}")

    return table


def main():
    """Main function - create both DynamoDB tables if they don't exist."""
    print("=" * 60)
    print("CloudBank Analytics - DynamoDB Table Setup")
    print("=" * 60)
    print(f"Region: ap-south-1 (Mumbai, India)")
    print(f"Timestamp: {datetime.now().isoformat()}")
    print()

    # Check existing tables
    users_exists = table_exists('CloudBank_Users')
    tx_exists = table_exists('CloudBank_Transactions')

    print(f"CloudBank_Users exists: {users_exists}")
    print(f"CloudBank_Transactions exists: {tx_exists}")
    print()

    # Create tables that don't exist
    if not users_exists:
        create_users_table()
    else:
        print("CloudBank_Users table already exists. Skipping creation.")

    if not tx_exists:
        create_transactions_table()
    else:
        print("CloudBank_Transactions table already exists. Skipping creation.")

    print()
    print("=" * 60)
    print("Setup complete!")
    print("=" * 60)

    # Verify tables are accessible
    print("\nVerifying table accessibility...")
    try:
        users_table = dynamodb.Table('CloudBank_Users')
        users_table.load()
        print("✓ CloudBank_Users table is accessible.")
    except Exception as e:
        print(f"✗ CloudBank_Users table verification failed: {e}")

    try:
        tx_table = dynamodb.Table('CloudBank_Transactions')
        tx_table.load()
        print("✓ CloudBank_Transactions table is accessible.")
    except Exception as e:
        print(f"✗ CloudBank_Transactions table verification failed: {e}")


if __name__ == '__main__':
    main()