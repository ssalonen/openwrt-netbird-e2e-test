#!/usr/bin/env python3
"""Attest the exact OpenWrt tool archives and guest image used by one build."""
import hashlib
import json
import os
import re
import sys
import urllib.request
from pathlib import Path


def digest(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def record(work, output, base, release, arch, pr_commit, pr_number, resolve_commit,
           base_commit='', before_source='', live_master_sha=''):
    work, output = Path(work), Path(output)
    version = (work / 'version.buildinfo').read_text().strip()
    match = re.fullmatch(r'r[0-9]+-([a-f0-9]{7,40})', version)
    if not match:
        raise ValueError('unrecognized firmware version.buildinfo')
    commit = resolve_commit(match.group(1))
    if not re.fullmatch(r'[a-f0-9]{40}', commit) or not commit.startswith(match.group(1)):
        raise ValueError('firmware commit does not match version.buildinfo')

    def tool(kind):
        name, sha = (work / f'{kind}.metadata').read_text().strip().split()
        if '/' in name or not re.fullmatch(r'[a-f0-9]{64}', sha):
            raise ValueError('invalid tool archive metadata')
        return {'filename': name, 'url': f'{base}/{name}', 'sha256': sha}

    apk_hash = (output / 'netbird.apk.sha256').read_text().split()[0]
    if not re.fullmatch(r'[a-f0-9]{64}', apk_hash):
        raise ValueError('invalid package checksum')
    package_version = (work / 'netbird-version').read_text().strip()
    if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', package_version):
        raise ValueError('invalid NetBird package version')
    result = {'arch': arch, 'pr_number': pr_number, 'pr_commit': pr_commit,
            'openwrt_release': release, 'firmware_version': version,
            'firmware_commit': commit, 'target_url': base,
            'sdk': tool('sdk'), 'imagebuilder': tool('imagebuilder'),
            'netbird_package_version': package_version, 'netbird_apk_sha256': apk_hash,
            'guest_image': {'filename': 'guest.img.gz', 'sha256': digest(output / 'guest.img.gz')}}
    package_release_file = work / 'netbird-release'
    if package_release_file.exists():
        package_release = package_release_file.read_text().strip()
        if not re.fullmatch(r'[0-9]+', package_release):
            raise ValueError('invalid candidate package release')
        result['netbird_package_release'] = package_release
    if base_commit:
        if not re.fullmatch(r'[a-f0-9]{40}', base_commit):
            raise ValueError('invalid baseline commit')
        base_version = (work / 'baseline-version').read_text().strip()
        base_release = (work / 'baseline-release').read_text().strip()
        if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', base_version) or not re.fullmatch(r'[0-9]+', base_release):
            raise ValueError('invalid baseline version/release')
        baseline_apk = output / f'netbird-{base_version}-r{base_release}.apk'
        baseline_hash = (output / 'baseline-netbird.apk.sha256').read_text().split()[0]
        if not re.fullmatch(r'[a-f0-9]{64}', baseline_hash) or baseline_hash != digest(baseline_apk):
            raise ValueError('baseline APK checksum does not match built package')
        candidate_hash = digest(output / 'upgrade-netbird.apk')
        if apk_hash != candidate_hash:
            raise ValueError('candidate APK checksum does not match built package')
        baked_path = Path((work / 'baked-baseline-apk.path').read_text().strip())
        if not baked_path.is_file():
            raise ValueError('ImageBuilder-signed baseline APK unavailable')
        baked_hash = digest(baked_path)
        if before_source not in ('live_master', 'explicit') or not re.fullmatch(r'[a-f0-9]{40}', live_master_sha):
            raise ValueError('invalid before-state source or live master SHA')
        if before_source == 'live_master' and live_master_sha != base_commit:
            raise ValueError('live master baseline does not match selected commit')
        if before_source == 'explicit' and live_master_sha == base_commit:
            raise ValueError('historical baseline must predate live master')
        result.update(base_commit=base_commit, before_source=before_source,
                      live_master_sha=live_master_sha, base_package_version=base_version,
                      base_package_release=base_release, baseline_apk_sha256=baseline_hash,
                      baked_baseline_apk_sha256=baked_hash,
                      upgrade_apk_sha256=candidate_hash)
    return result


def parse_patch_header(short, line):
    if not re.fullmatch(r'[a-f0-9]{7,40}', short):
        raise ValueError('invalid firmware commit prefix')
    header = re.fullmatch(rb'From ([a-f0-9]{40}) Mon Sep 17 00:00:00 2001\r?\n', line)
    if not header:
        raise ValueError('unrecognized firmware commit patch header')
    commit = header.group(1).decode('ascii')
    if not commit.startswith(short):
        raise ValueError('firmware commit does not match version.buildinfo')
    return commit


def resolve_commit(short):
    if not re.fullmatch(r'[a-f0-9]{7,40}', short):
        raise ValueError('invalid firmware commit prefix')
    # Public patch endpoint avoids unauthenticated GitHub API rate limits on
    # shared GitHub-hosted runners. Do not give PR-built code a GitHub token.
    url = f'https://github.com/openwrt/openwrt/commit/{short}.patch'
    with urllib.request.urlopen(urllib.request.Request(url, headers={'User-Agent': 'netbird-openwrt-e2e'}),
                                timeout=30) as response:
        return parse_patch_header(short, response.readline(128))


if __name__ == '__main__':
    try:
        result = record(os.environ['BUILD_WORK'], os.environ['BUILD_OUTPUT'], os.environ['TARGET_URL'],
                        os.environ['OPENWRT_RELEASE'], os.environ['GUEST_ARCH'],
                        os.environ['PACKAGES_REF'], int(os.environ['PR_NUMBER']), resolve_commit,
                        os.environ.get('VERSION_BASE_REF', ''),
                        os.environ.get('BASELINE_SOURCE', ''), os.environ.get('LIVE_MASTER_REF', ''))
        destination = Path(os.environ['BUILD_OUTPUT']) / 'provenance.json'
        destination.write_text(json.dumps(result, indent=2) + '\n')
        print(f"Built {result['arch']}: {result['firmware_version']} ({result['firmware_commit']}); "
              f"PR #{result['pr_number']} at {result['pr_commit']}")
    except (ValueError, KeyError) as error:
        sys.exit(str(error))
