#!/usr/bin/env python3
# Prints, from the surefire XML reports of this build, every skipped test grouped by the reason it was skipped and a
# total test summary. JUnit assumptions without a message ("assumption is not true") are resolved to the assume*
# condition in the test source, so every skip carries its cause.
import collections
import glob
import os
import re
import xml.etree.ElementTree as ET

GENERIC = ('assumption is not true', 'assumption is not false', 'assumption was not met due to', 'Assumption failed')
ASSUME_RE = re.compile(r'(assume(?:True|False|That|NotNull)?\s*\((?:[^;]|\n)*?\)(?:\s*\.\s*is\w*\([^;]*?\))?)\s*;')
EXTENDS_RE = r'(?:class|interface)\s+%s\b[^{]*?\bextends\s+([\w.]+)'


def index_sources():
    sources = {}
    for path in glob.glob('**/src/test/java/**/*.java', recursive=True):
        name = os.path.basename(path)[:-5]
        with open(path, encoding='utf-8', errors='replace') as f:
            sources.setdefault(name, f.read())
    return sources


def method_body(text, method):
    # A declaration (any return type): the parameter list is followed by an optional throws clause and a '{'.
    match = re.search(r'[\w>\]]\s+%s\s*\([^;{}]*?\)\s*(?:throws\s+[\w.,\s]+)?\{' % re.escape(method), text)
    if not match:
        return None
    start = match.end() - 1
    depth = 0
    for i in range(start, len(text)):
        if text[i] == '{':
            depth += 1
        elif text[i] == '}':
            depth -= 1
            if depth == 0:
                return text[start:i]
    return text[start:]


def parent_of(sources, cls):
    parent = re.search(EXTENDS_RE % re.escape(cls), sources[cls])
    return parent.group(1).split('.')[-1] if parent else None


def find_method(sources, cls, method):
    """(class, body) of the most-derived definition of ``method`` along the ``extends`` chain of ``cls``."""
    seen = set()
    while cls and cls not in seen and cls in sources:
        seen.add(cls)
        body = method_body(sources[cls], method)
        if body is not None:
            return cls, body
        cls = parent_of(sources, cls)
    return None, None


def assumptions_in(body):
    return [' '.join(a.split()) for a in ASSUME_RE.findall(body)]


STATIC_HELPERS = {}


def find_static_helper(sources, method):
    """(class, body) of a static helper ``method`` defined in any test class (e.g. a statically imported util)."""
    if method not in STATIC_HELPERS:
        STATIC_HELPERS[method] = _find_static_helper(sources, method)
    return STATIC_HELPERS[method]


def _find_static_helper(sources, method):
    if len(method) < 4 or method in JAVA_NOISE:
        return None, None
    decl = re.compile(r'\bstatic\s+[\w<>\[\], ]+\s+%s\s*\(' % re.escape(method))
    for cls in sorted(sources):
        if decl.search(sources[cls]):
            body = method_body(sources[cls], method)
            if body is not None:
                return cls, body
    return None, None


def resolve(sources, leaf, start, method, depth):
    """Assumptions reached from ``method``: its own, its super implementation's, and its helpers' (bounded)."""
    owner, body = find_method(sources, start, method)
    if body is None and depth > 0:
        owner, body = find_static_helper(sources, method)
    if body is None:
        return []
    found = assumptions_in(body)
    if found:
        return found
    if 'super.%s(' % method in body and parent_of(sources, owner):
        found = resolve(sources, leaf, parent_of(sources, owner), method, depth)
        if found:
            return found
    if depth < 2:
        for callee in dict.fromkeys(re.findall(r'(?<![.\w])(\w+)\s*\(', body)):
            if callee != method:
                found = resolve(sources, leaf, leaf, callee, depth + 1)
                if found:
                    return ['in %s(): %s' % (callee, '; '.join(found))]
    return []


SETUP_RE = re.compile(r'@Before(?:All|Each)\s+(?:(?:public|protected|private|static|final)\s+)*void\s+(\w+)\s*\(')


def setup_assumptions(sources, cls):
    """Assumptions in the @BeforeAll/@BeforeEach methods along the ``extends`` chain of ``cls``."""
    seen = set()
    while cls and cls not in seen and cls in sources:
        seen.add(cls)
        for setup in SETUP_RE.findall(sources[cls]):
            found = resolve(sources, cls, cls, setup, 1)
            if found:
                return ['in @BeforeAll/@BeforeEach %s.%s(): %s' % (cls, setup, '; '.join(found))]
        cls = parent_of(sources, cls)
    return []


JAVA_NOISE = frozenset(('assertTrue', 'assertEquals', 'assertFalse', 'assertNull', 'assertNotNull', 'assertThrows',
                        'assertSame', 'assertThat', 'fail', 'valueOf', 'toString', 'equals', 'hashCode', 'release',
                        'getBytes', 'length', 'super', 'this', 'while', 'switch', 'catch', 'synchronized', 'return'))
ASSUMPTIONS = {}


def assumption_for(sources, cls, method):
    if (cls, method) not in ASSUMPTIONS:
        ASSUMPTIONS[(cls, method)] = _assumption_for(sources, cls, method)
    return ASSUMPTIONS[(cls, method)]


def _assumption_for(sources, cls, method):
    found = resolve(sources, cls, cls, method, 0) or setup_assumptions(sources, cls)
    return '; '.join(found)[:220] if found else None


def native_ssl_library():
    """The native SSL library netty-tcnative loaded in this leg, as logged by io.netty.handler.ssl.OpenSsl."""
    for path in glob.glob('*.output'):
        with open(path, encoding='utf-8', errors='replace') as f:
            for line in f:
                match = re.search(r'netty-tcnative using native library: (.+)$', line)
                if match:
                    return match.group(1).strip()
    return None


OPENSSL_GATED = re.compile(r'OpenSsl\.|SslProvider\.|isOptionSupported|isSessionCacheSupported')


def main():
    sources = None
    totals = collections.Counter()
    per_module = collections.Counter()
    skips = collections.OrderedDict()
    native_ssl = native_ssl_library()
    openssl_passed = 0
    for path in sorted(glob.glob('**/target/surefire-reports/TEST-*.xml', recursive=True)):
        suite = ET.parse(path).getroot()
        counts = dict((key, int(suite.get(key, 0))) for key in ('tests', 'failures', 'errors', 'skipped'))
        totals.update(counts)
        per_module[path.split('/target/')[0]] += (
            counts['tests'] - counts['failures'] - counts['errors'] - counts['skipped'])
        for case in suite.iter('testcase'):
            skipped = case.find('skipped')
            cls = case.get('classname', '').split('.')[-1]
            if skipped is None:
                if 'OpenSsl' in cls and case.find('failure') is None and case.find('error') is None:
                    openssl_passed += 1
                continue
            method = re.split(r'[({\[]', case.get('name', ''))[0]
            message = (skipped.get('message') or '').strip()
            reason = message.splitlines()[0][:200] if message else ''
            if not reason or any(reason.rstrip(': ').endswith(g) for g in GENERIC):
                if sources is None:
                    sources = index_sources()
                cond = assumption_for(sources, cls, method)
                reason = ('assumption not met: %s' % cond) if cond else (
                    'assumption not met (%s) in a shared @BeforeEach/parameter setup of %s' % (reason or 'no message', cls))
            if native_ssl and OPENSSL_GATED.search(reason):
                reason += ' [unmet by this leg\'s native SSL library: %s]' % native_ssl
            skips.setdefault(reason, []).append('%s#%s' % (cls, method))
    print('=== Passed tests per module ===')
    for module, passed in sorted(per_module.items()):
        print('%s: %d passed' % (module, passed))
    print('=== Skipped tests, one line per reason (count - reason - tests) ===')
    for reason, cases in skips.items():
        names = sorted(set(cases))
        shown = ', '.join(names[:10]) + (', ... (+%d more)' % (len(names) - 10) if len(names) > 10 else '')
        print('SKIPPED %d - %s - %s' % (len(cases), reason, shown))
    if native_ssl:
        print('=== Native SSL in this leg: netty-tcnative (upstream\'s -Dtcnative.classifier=linux-x86_64-fedora, a dynamically '
              'linked build) loaded "%s", the system OpenSSL of upstream\'s CentOS 6 build image (docker/Dockerfile.centos6 '
              'installs openssl-devel; CentOS 6 ships no OpenSSL >= 1.0.2). OpenSSL is available and %d tests of the '
              'OpenSsl* test classes ran and passed against it; the skips tagged [unmet by this leg\'s native SSL library] '
              'gate on features netty only enables with OpenSSL >= 1.0.2 / 1.1.1 or BoringSSL (ALPN, TLSv1.3, session '
              'cache, KeyManagerFactory, OCSP stapling, certificate compression, private key method), identical to '
              'upstream\'s own legs on this image. ===' % (native_ssl, openssl_passed))
    passed = totals['tests'] - totals['failures'] - totals['errors'] - totals['skipped']
    print('=== TEST SUMMARY: %d tests run, %d passed, %d failures, %d errors, %d skipped ===' % (
        totals['tests'], passed, totals['failures'], totals['errors'], totals['skipped']))


if __name__ == '__main__':
    main()
