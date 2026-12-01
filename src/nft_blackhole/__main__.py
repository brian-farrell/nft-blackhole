
"""
whitelist/blacklist IP addresses in nftables
"""

import argparse
from importlib.metadata import version, PackageNotFoundError
import ssl
from subprocess import DEVNULL, run
import sys
import urllib.request

from . import DEBUG_FLAG, NftbArgs
from .config import Config
from .exceptions import NftbError
from .logger import logger


def start(config: Config):
    """Starting nft-blackhole"""
    logger.info('Starting nft-blackhole...')
    config.set_nft_conf()
    config.fetch_all_lists()
    config.apply_nft_sets()
    logger.info("NFT Sets applied. nft-blackhole complete!")


def stop(config: Config):
    """Stopping nft-blackhole"""
    logger.info('Stopping nft-blackhole...')
    if DEBUG_FLAG or config.dry_run:
        logger.debug(f'DEBUG_FLAG is {DEBUG_FLAG}. --dry-run is {config.dry_run}. Stopping nft-blackhole...')
    else:
        _ = run(['nft', 'delete', 'table', 'inet', 'blackhole'], check=True)


def restart(config: Config):
    logger.info("Re-starting nft-blackhole...")
    stop(config=config)
    start(config=config)


def reload(config: Config):
    logger.info("Re-loading nft-blackhole sets...")

    result = run(
        ['nft', 'list', 'chain', 'inet', 'blackhole', 'input'],
        stdout=DEVNULL, stderr=DEVNULL, check=False
    )

    if result.returncode == 0:
        config.fetch_all_lists()
        config.apply_nft_sets(reload=True)
    else:
        start(config=config)

    logger.info("NFT Sets applied. nft-blackhole complete!")


def parse_cmd() -> NftbArgs:
    desc: str = 'whitelist/blacklist IP addresses in nftables'
    parser = argparse.ArgumentParser(description=desc)
    
    _ = parser.add_argument(
        'cmd',
        choices=('start', 'stop', 'restart', 'reload', 'config'),
        help='Action to perform with nft-blackhole',
        action='store',
    )

    # TODO: Wire this up!
    _ = parser.add_argument(
        '--dry-run',
        help='Run command and show what would be done without actually doing it',
        action='store_true'
    )

    _ = parser.add_argument(
        '--ignore-certs',
        help='Ignore bad/missing SSL certificates when downloading lists',
        action='store_true',
    )

    # TODO: Wire this up!
    _ = parser.add_argument(
        '--ignore-warnings',
        help='Ignore warnings about configuration issues',
        action='store_true',
    )

    args: NftbArgs = NftbArgs(**vars(parser.parse_args()))  # pyright: ignore[reportAny]

    return args


def main():
    try:
        __version__ = version("nft-blackhole")
    except PackageNotFoundError:
        # package is not installed
        __version__ = '0.0.0'

    logger.info(f'RUNNING NFT-BLACKHOLE VERSION: {__version__}')

    args = parse_cmd()
    cmd: str = args.cmd

    logger.info(f'NFT_BLACKHOLE_DEBUG: {DEBUG_FLAG}')


    try:
        config = Config(args)
    except NftbError as e:
        logger.error(e)
        sys.exit(e.exit_code)

    if args.ignore_certs:
        config.ignore_certs = args.ignore_certs

    # urllib setup
    ctx = ssl.create_default_context()

    if config.ignore_certs:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    https_handler = urllib.request.HTTPSHandler(context=ctx)
    opener = urllib.request.build_opener(https_handler)
    opener.addheaders = [(
        'User-agent',
        f'Mozilla/5.0 (compatible; nft-blackhole/{__version__}; +https://github.com/brian-farrell/nft-blackhole)'
        )]
    urllib.request.install_opener(opener)

    if cmd == 'start':
        start(config)
    elif cmd == 'stop':
        stop(config)
    elif cmd == 'restart':
        stop(config)
        start(config)
    elif cmd == 'reload':
        reload(config)
    elif cmd == 'config':
        print(config)
