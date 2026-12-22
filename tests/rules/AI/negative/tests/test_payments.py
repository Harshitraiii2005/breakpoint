def charge(account, amount):
    """Take a payment from the account's balance."""
    if account.balance - amount < 0:
        raise ValueError("insufficient balance")
    account.balance -= amount
    return account.balance
