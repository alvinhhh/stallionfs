"""Per-slice Developer ID checks for the final app distribution."""

from contextlib import ExitStack
import ctypes as ct
import hashlib
import math
import os
import struct
from typing import NamedTuple


MH_EXECUTE = 2
MH_DYLIB = 6
MH_BUNDLE = 8
MH_64 = b'\xcf\xfa\xed\xfe'
FAT = {b'\xca\xfe\xba\xbe': struct.Struct('>IIIII'),
       b'\xca\xfe\xba\xbf': struct.Struct('>IIQQII')}
OTHER_MAGIC = {bytes.fromhex(value) for value in ('cefaedfe', 'feedfacf', 'feedface', 'bebafeca', 'bfbafeca')}
# The subtype high bit marks the versioned arm64e ABI or CPU_SUBTYPE_LIB64 on Intel.
ARCHITECTURES = {(0x100000c, 0): 'arm64', (0x100000c, 2): 'arm64e',
                 (0x100000c, 0x80000002): 'arm64e',
                 (0x1000007, 3): 'x86_64', (0x1000007, 0x80000003): 'x86_64'}


class Slice(NamedTuple):
    cpu: int
    subtype: int
    offset: int
    kind: int


def _thin(data, offset, size):
    end = offset + size
    if size < 32 or end > len(data) or data[offset:offset + 4] != MH_64:
        raise ValueError('Invalid Mach-O slice')
    cpu, subtype, kind, count, length = struct.unpack_from('<5I', data, offset + 4)
    if (cpu, subtype) not in ARCHITECTURES or kind not in (MH_EXECUTE, MH_DYLIB, MH_BUNDLE):
        raise ValueError('Unsupported Mach-O architecture or file type')
    cursor = offset + 32
    limit = cursor + length
    if limit > end or not 0 < count <= 65535:
        raise ValueError('Invalid Mach-O command table')
    signature = False
    for _ in range(count):
        if cursor + 8 > limit:
            raise ValueError('Truncated Mach-O command')
        command, extent = struct.unpack_from('<II', data, cursor)
        if extent < 8 or extent % 8 or cursor + extent > limit:
            raise ValueError('Invalid Mach-O command size')
        if command == 0x1d:  # LC_CODE_SIGNATURE
            if signature or extent != 16:
                raise ValueError('Invalid signature command')
            start, length = struct.unpack_from('<II', data, cursor + 8)
            if offset + start < limit or not length or start + length != size:
                raise ValueError('Invalid signature extent')
            signature = True
        cursor += extent
    if cursor != limit or not signature:
        raise ValueError('Missing signature or inconsistent Mach-O commands')
    return Slice(cpu, subtype, offset, kind)


def slices(data):
    """Return the complete supported slice table, or () for non-Mach-O data."""
    magic = data[:4]
    if magic == MH_64:
        return (_thin(data, 0, len(data)),)
    if magic in OTHER_MAGIC:
        raise ValueError('Unsupported Mach-O encoding')
    if magic not in FAT:
        return ()
    record = FAT[magic]
    count = int.from_bytes(data[4:8], 'big')
    cursor = 8 + count * record.size
    if not 1 <= count <= 3 or cursor > len(data):
        raise ValueError('Invalid universal header')
    entries = record.iter_unpack(data[8:cursor])
    result = []
    seen = set()
    for cpu, subtype, offset, size, align, *reserved in sorted(entries, key=lambda entry: entry[2]):
        if (any(reserved) or align > 30 or offset % (1 << align) or offset < cursor
                or offset > len(data) or data.count(b'\0', cursor, offset) != offset - cursor):
            raise ValueError('Invalid universal slice layout')
        item = _thin(data, offset, size)
        arch = ARCHITECTURES[item.cpu, item.subtype]
        if ((cpu, subtype) != (item.cpu, item.subtype) or arch in seen
                or result and result[0].kind != item.kind):
            raise ValueError('Inconsistent universal slices')
        result.append(item)
        seen.add(arch)
        cursor = offset + size
    if cursor != len(data):
        raise ValueError('Unexpected data after universal slices')
    return tuple(result)


class Signature(NamedTuple):
    main: bytes
    identifier: str
    team: str
    flags: int
    timestamp: float
    entitlements: dict
    signer: str
    cdhash: bytes


# Public Security and CoreFoundation interfaces. Load only for a distribution check.
Ref, Index, Boolean = ct.c_void_p, ct.c_long, ct.c_ubyte
UInt, Status = ct.c_uint32, ct.c_int32
Refs = ct.POINTER(Ref)
UTF8 = 0x08000100
SINT64 = 4
STRICT = 1 << 4
NO_NETWORK = 1 << 29
SIGNING_INFORMATION = 1 << 1


class SecurityError(ValueError):
    def __init__(self, operation, status):
        super().__init__(f'{operation} failed (OSStatus {status})')
        self.operation = operation
        self.status = status


class Security:
    def __init__(self):
        root = '/System/Library/Frameworks/'
        self.sec = ct.CDLL(root + 'Security.framework/Security')
        self.cf = ct.CDLL(root + 'CoreFoundation.framework/CoreFoundation')

        def bind(name, result, *arguments):
            library = self.sec if name.startswith('Sec') else self.cf
            function = getattr(library, name)
            function.argtypes = arguments
            function.restype = result
            return function

        try:
            self.key_callbacks = ct.byref(ct.c_byte.in_dll(self.cf, 'kCFTypeDictionaryKeyCallBacks'))
            self.types = {name: bind(name + 'GetTypeID', ct.c_ulong)() for name in (
                'CFURL', 'CFDictionary', 'CFArray', 'CFData', 'CFString', 'CFNumber', 'CFBoolean',
                'CFDate', 'SecRequirement', 'SecStaticCode', 'SecCertificate')}
            bind('CFRelease', None, Ref)
            bind('CFGetTypeID', ct.c_ulong, Ref)
            bind('CFURLCreateFromFileSystemRepresentation', Ref, Ref, ct.c_char_p, Index, Boolean)
            bind('CFURLGetFileSystemRepresentation', Boolean, Ref, Boolean, Ref, Index)
            bind('CFStringCreateWithCString', Ref, Ref, ct.c_char_p, UInt)
            bind('CFStringGetCString', Boolean, Ref, Ref, Index, UInt)
            bind('CFStringGetLength', Index, Ref)
            bind('CFNumberCreate', Ref, Ref, Index, Ref)
            bind('CFNumberGetValue', Boolean, Ref, Index, Ref)
            bind('CFNumberIsFloatType', Boolean, Ref)
            bind('CFBooleanGetValue', Boolean, Ref)
            bind('CFDateGetAbsoluteTime', ct.c_double, Ref)
            bind('CFDictionaryCreate', Ref, Ref, Refs, Refs, Index, Ref, Ref)
            bind('CFDictionaryGetCount', Index, Ref)
            bind('CFDictionaryGetKeysAndValues', None, Ref, Refs, Refs)
            bind('CFDictionaryGetValue', Ref, Ref, Ref)
            bind('CFArrayGetCount', Index, Ref)
            bind('CFArrayGetValueAtIndex', Ref, Ref, Index)
            bind('CFDataGetLength', Index, Ref)
            bind('CFDataGetBytePtr', Ref, Ref)
            bind('SecCertificateCopyData', Ref, Ref)
            bind('SecRequirementCreateWithString', Status, Ref, UInt, Refs)
            bind('SecStaticCodeCreateWithPathAndAttributes', Status, Ref, UInt, Ref, Refs)
            bind('SecStaticCodeCheckValidity', Status, Ref, UInt, Ref)
            bind('SecCodeCopySigningInformation', Status, Ref, UInt, Refs)
        except AttributeError as error:
            raise ValueError('Required code signing API unavailable') from error

    def _typed(self, value, kind):
        if not value or self.cf.CFGetTypeID(value) != self.types[kind]:
            raise ValueError('Missing or malformed signing information')
        return value

    def _key(self, name):
        try:
            return self._typed(Ref.in_dll(self.sec, 'kSecCode' + name).value, 'CFString')
        except ValueError as error:
            raise ValueError('Required signing information key unavailable') from error

    def _string(self, value):
        self._typed(value, 'CFString')
        buffer = ct.create_string_buffer(4096)
        if not self.cf.CFStringGetCString(value, buffer, len(buffer), UTF8):
            raise ValueError('Invalid signing string')
        text = buffer.value.decode('utf-8')
        if not text or len(text.encode('utf-16-le')) != 2 * self.cf.CFStringGetLength(value):
            raise ValueError('Empty or truncated signing string')
        return text

    def _data(self, value, limit):
        size = self.cf.CFDataGetLength(self._typed(value, 'CFData'))
        if not 0 < size <= limit or not (address := self.cf.CFDataGetBytePtr(value)):
            raise ValueError('Invalid signing data')
        return ct.string_at(address, size)

    def _entitlements(self, dictionary, blob):
        if blob:
            self._typed(blob, 'CFData')
            if self.cf.CFDataGetLength(blob) <= 0 or not dictionary:
                raise ValueError('Undecodable signed entitlements')
        if not dictionary:
            return {}
        count = self.cf.CFDictionaryGetCount(self._typed(dictionary, 'CFDictionary'))
        if not 0 <= count <= 4:
            raise ValueError('Unexpected signed entitlements')
        keys, values = (Ref * count)(), (Ref * count)()
        self.cf.CFDictionaryGetKeysAndValues(dictionary, keys, values)
        result = {}
        for key, value in zip(keys, values):
            name = self._string(key)
            if name in result or not value:
                raise ValueError('Invalid entitlement entry')
            if self.cf.CFGetTypeID(value) == self.types['CFBoolean']:
                result[name] = bool(self.cf.CFBooleanGetValue(value))
            else:
                result[name] = self._string(value)
        return result

    def _unsigned_number(self, value):
        number = self._typed(value, 'CFNumber')
        result = ct.c_int64()
        if (self.cf.CFNumberIsFloatType(number)
                or not self.cf.CFNumberGetValue(number, SINT64, ct.byref(result))
                or not 0 <= result.value <= 0xffffffff):
            raise ValueError('Invalid integer signing information')
        return result.value

    def _signature(self, info, own):
        def get(name):
            return self.cf.CFDictionaryGetValue(info, self._key('Info' + name))

        if (self._unsigned_number(get('TotalSignatures')) != 1
                or self._unsigned_number(get('ChosenSignature')) != 1):
            raise ValueError('Expected exactly one signature in slot one')
        url = self._typed(get('MainExecutable'), 'CFURL')
        path = ct.create_string_buffer(4096)
        if not self.cf.CFURLGetFileSystemRepresentation(url, True, path, len(path)):
            raise ValueError('Cannot determine signed executable')
        flags = self._unsigned_number(get('Flags'))
        timestamp = self.cf.CFDateGetAbsoluteTime(self._typed(get('Timestamp'), 'CFDate'))
        if not math.isfinite(timestamp):
            raise ValueError('Invalid timestamp')
        chain = self._typed(get('Certificates'), 'CFArray')
        if self.cf.CFArrayGetCount(chain) < 2:
            raise ValueError('Missing signing chain')
        leaf = self._typed(self.cf.CFArrayGetValueAtIndex(chain, 0), 'SecCertificate')
        der = own(self.sec.SecCertificateCopyData(leaf), 'CFData')
        return Signature(path.value, self._string(get('Identifier')), self._string(get('TeamIdentifier')),
                         flags, timestamp, self._entitlements(get('EntitlementsDict'), get('Entitlements')),
                         hashlib.sha256(self._data(der, 1024 * 1024)).hexdigest(), self._data(get('Unique'), 64))

    def inspect(self, target, is_bundle, item, requirement):
        with ExitStack() as stack:
            def own(value, kind):
                if value:
                    stack.callback(self.cf.CFRelease, value)
                return self._typed(value, kind)

            def create(operation, kind, *args):
                result = Ref()
                status = getattr(self.sec, operation)(*args, ct.byref(result))
                if status != 0:
                    raise SecurityError(operation, status)
                return own(result.value, kind)

            path = os.fsencode(target)
            url = own(self.cf.CFURLCreateFromFileSystemRepresentation(None, path, len(path), is_bundle), 'CFURL')
            text = own(self.cf.CFStringCreateWithCString(None, requirement.encode('ascii'), UTF8), 'CFString')
            rule = create('SecRequirementCreateWithString', 'SecRequirement', text, 0)
            attributes = {'Architecture': item.cpu, 'Subarchitecture': ct.c_int32(item.subtype).value}
            if item.offset:
                attributes['UniversalFileOffset'] = item.offset
            count = len(attributes)
            keys = (Ref * count)(*(self._key('Attribute' + key) for key in attributes))
            values = (Ref * count)(*(own(self.cf.CFNumberCreate(None, SINT64, ct.byref(ct.c_int64(n))),
                                         'CFNumber') for n in attributes.values()))
            # Compare keys by CF equality. The numbers outlive this borrowing dictionary.
            attrs = own(self.cf.CFDictionaryCreate(None, keys, values, count, self.key_callbacks, None),
                        'CFDictionary')
            code = create('SecStaticCodeCreateWithPathAndAttributes', 'SecStaticCode', url, 0, attrs)
            status = self.sec.SecStaticCodeCheckValidity(code, STRICT | NO_NETWORK, rule)
            if status != 0:
                raise SecurityError('SecStaticCodeCheckValidity', status)
            info = create('SecCodeCopySigningInformation', 'CFDictionary', code, SIGNING_INFORMATION)
            return self._signature(info, own)
