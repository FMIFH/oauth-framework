#!/usr/bin/env python3
"""
Key Rotation Background Worker Daemon.
This worker runs continuously, performing the signing key rotation check
immediately upon start, and then once every 24 hours (daily).
"""

import asyncio
import os
import sys

# Add project root to path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from src.config import settings
from src.core.database import close_db, get_sessionmaker
from src.core.redis import close_redis
from src.repositories.authorization_code_repo import AuthorizationCodeRepository
from src.services.key_manager import rotate_keys


async def check_and_rotate():
    """Execute the key rotation routine."""
    print("[*] Worker triggering key rotation check...")
    sessionmaker = get_sessionmaker()
    try:
        async with sessionmaker() as db:
            rotated = await rotate_keys(db=db, master_key_hex=settings.master_encryption_key)
            if rotated:
                print(f"[+] Worker successfully rotated {len(rotated)} key(s):")
                for key in rotated:
                    print(f"    - Algorithm: {key.algorithm}, Kid: {key.kid}")
            else:
                print("[+] Worker checked keys: no rotation required today.")
    except Exception as e:
        print(f"[-] Worker encountered error during rotation check: {e}", file=sys.stderr)


async def prune_expired_codes():
    """Prune expired authorization codes from the database."""
    print("[*] Worker triggering expired authorization codes pruning...")
    sessionmaker = get_sessionmaker()
    try:
        async with sessionmaker() as db:
            auth_code_repo = AuthorizationCodeRepository(db)
            await auth_code_repo.delete_expired_codes()
            print("[+] Worker successfully pruned expired authorization codes.")
    except Exception as e:
        print(f"[-] Worker encountered error during expired codes pruning: {e}", file=sys.stderr)


async def rotation_loop():
    """Loop to check and rotate signing keys every 24 hours."""
    daily_interval = 24 * 60 * 60  # 24 hours
    while True:
        await check_and_rotate()
        print("[*] Key rotation worker sleeping for 24 hours...")
        try:
            await asyncio.sleep(daily_interval)
        except asyncio.CancelledError:
            print("[*] Key rotation loop cancelled.")
            break
        except Exception as e:
            print(f"[-] Key rotation loop error: {e}", file=sys.stderr)
            await asyncio.sleep(60)


async def pruning_loop():
    """Loop to prune expired authorization codes every 10 minutes."""
    pruning_interval = 10 * 60  # 10 minutes
    while True:
        await prune_expired_codes()
        print("[*] Pruning worker sleeping for 10 minutes...")
        try:
            await asyncio.sleep(pruning_interval)
        except asyncio.CancelledError:
            print("[*] Pruning loop cancelled.")
            break
        except Exception as e:
            print(f"[-] Pruning loop error: {e}", file=sys.stderr)
            await asyncio.sleep(60)


async def main():
    print("[*] Starting Background Worker (Key Rotation & Auth Code Pruning)...")

    # Run loops as concurrent tasks
    rotation_task = asyncio.create_task(rotation_loop())
    prune_task = asyncio.create_task(pruning_loop())

    try:
        await asyncio.gather(rotation_task, prune_task)
    except asyncio.CancelledError:
        print("[*] Worker received cancellation request. Shutting down tasks...")
        rotation_task.cancel()
        prune_task.cancel()
        await asyncio.gather(rotation_task, prune_task, return_exceptions=True)
    finally:
        # Clean up connections
        await close_db()
        await close_redis()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("[*] Worker stopped by user.")
