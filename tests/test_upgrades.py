import base64
import hashlib
import importlib.util
import io
import json
import shutil
import sqlite3
import struct
import subprocess
import tempfile
import unittest
import zlib
from pathlib import Path

from forensick.core import Context
from forensick.models import Config
from forensick.crypto import verify_jwt, validate_key
from forensick.hashes import identify
from examples.generate_demo import dtmf


def rar_stored(name, content):
    def header(body):
        return struct.pack('<H',zlib.crc32(body)&0xffff)+body
    main=header(struct.pack('<BHHHI',0x73,0,13,0,0))
    filename=name.encode()
    body=struct.pack('<BHH',0x74,0x8000,32+len(filename))+struct.pack('<IIBIIBBHI',len(content),len(content),3,zlib.crc32(content)&0xffffffff,0,20,0x30,len(filename),0o100644)+filename
    return b'Rar!\x1a\x07\x00'+main+header(body)+content+header(struct.pack('<BHH',0x7b,0,7))


def fat_image():
    # FAT16 superfloppy with one deleted, unallocated one-cluster text file.
    sectors=5000
    data=bytearray(sectors*512)
    data[:3]=b'\xeb\x3c\x90'
    data[3:11]=b'FORSICK '
    struct.pack_into('<HBHBHHBHHHII',data,11,512,1,1,1,16,sectors,0xf8,20,32,64,0,0)
    data[510:512]=b'\x55\xaa'
    data[512:516]=b'\xf8\xff\xff\xff'
    root=(1+20)*512
    entry=bytearray(32)
    entry[:11]=b'\xe5ELETED TXT'
    entry[11]=0x20
    struct.pack_into('<H',entry,26,2)
    payload=b'CTF{native_deleted_fat}'
    struct.pack_into('<I',entry,28,len(payload))
    data[root:root+32]=entry
    start=(1+20+1)*512
    data[start:start+len(payload)]=payload
    return bytes(data)


class UpgradeTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.root=Path(self.temp.name)
        self.counter=0

    def tearDown(self):
        self.temp.cleanup()

    def scan(self,path,**kwargs):
        self.counter+=1
        kwargs.setdefault('budget',30)
        ctx=Context(Config(quiet=True,**kwargs),self.root/f'case{self.counter}')
        result=ctx.run([path])
        return ctx,result

    def flags(self,r):
        return {f['value'] for f in r['findings'] if f['category']=='flag'}

    def need(self,name):
        if not importlib.util.find_spec(name):
            self.skipTest(name+' optional dependency missing')

    def test_full_stream_hash_and_tail_flag_decode(self):
        path=self.root/'large.bin'
        data=b'\x00'*(2*1024*1024-10)+b'CTF{stream_boundary}\x00'+base64.b64encode(b'CTF{stream_decoded}')+b'\x00'
        path.write_bytes(data)
        _,r=self.scan(path,max_file_bytes=100)
        self.assertEqual(r['artifacts'][0]['sha256'],hashlib.sha256(data).hexdigest())
        self.assertEqual(r['artifacts'][0]['hash_scope'],'full')
        self.assertIn('CTF{stream_boundary}',self.flags(r))
        self.assertIn('CTF{stream_decoded}',self.flags(r))
        found=next(f for f in r['findings'] if f['value']=='CTF{stream_boundary}')
        self.assertEqual(found['offset'],2*1024*1024-10)

    def test_jwt_hmac_correct_wrong_and_claims(self):
        self.need('jwt')
        import jwt
        secret=b'synthetic-jwt-secret-at-least-32-bytes'
        token=jwt.encode({'sub':'analyst','exp':1},secret,algorithm='HS256')
        self.assertTrue(verify_jwt(token,secret,'HS256')['signature_valid'])
        self.assertFalse(verify_jwt(token,b'wrong-secret-with-at-least-32bytes','HS256')['signature_valid'])
        result=verify_jwt(token,secret,'HS256',True)
        self.assertTrue(result['signature_valid'])
        self.assertFalse(result['claims_valid'])
        self.assertFalse(verify_jwt(token,secret,'HS384')['signature_valid'])
        with self.assertRaises(ValueError):
            verify_jwt(token,secret,'none')

    def test_jwt_scan_integration(self):
        self.need('jwt')
        import jwt
        key=self.root/'key'
        key.write_bytes(b'synthetic-jwt-secret-at-least-32-bytes')
        path=self.root/'token.txt'
        path.write_text(jwt.encode({'sub':'analyst'},key.read_bytes(),algorithm='HS256'))
        _,r=self.scan(path,jwt_key_file=str(key),jwt_algorithm='HS256')
        self.assertTrue(any(f['method']=='jwt-verification' and f['details']['signature_valid'] for f in r['findings']))

    def test_rsa_key_validation_and_jwt(self):
        self.need('cryptography')
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.hazmat.primitives import serialization as s
        key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        private=key.private_bytes(s.Encoding.PEM,s.PrivateFormat.PKCS8,s.NoEncryption())
        public=key.public_key().public_bytes(s.Encoding.PEM,s.PublicFormat.SubjectPublicKeyInfo)
        self.assertTrue(validate_key(private)['valid'])
        self.assertTrue(validate_key(public)['valid'])
        self.assertFalse(validate_key(b'-----BEGIN PRIVATE KEY-----\nbroken\n-----END PRIVATE KEY-----')['valid'])
        locked=key.private_bytes(s.Encoding.PEM,s.PrivateFormat.PKCS8,s.BestAvailableEncryption(b'example'))
        self.assertIsNone(validate_key(locked)['valid'])
        self.assertTrue(validate_key(locked,b'example')['valid'])
        if importlib.util.find_spec('jwt'):
            import jwt
            token=jwt.encode({'sub':'x'},private,algorithm='RS256')
            self.assertTrue(verify_jwt(token,public,'RS256')['signature_valid'])
            self.assertFalse(verify_jwt(token,public,'HS256')['signature_valid'])

    def test_hash_identification_ambiguity(self):
        self.assertEqual(identify('a'*32)['confidence'],'low')
    def test_wal_incorporated_without_original_changes(self):
        source=self.root/'writer.db'
        writer=sqlite3.connect(source)
        writer.execute('PRAGMA journal_mode=WAL')
        writer.execute('PRAGMA wal_autocheckpoint=0')
        writer.execute('CREATE TABLE events(note TEXT)')
        writer.commit()
        writer.execute('PRAGMA wal_checkpoint(TRUNCATE)')
        writer.execute('INSERT INTO events VALUES (?)',('CTF{committed_wal}',))
        writer.commit()
        evidence=self.root/'evidence';evidence.mkdir()
        db=evidence/'history.db';wal=evidence/'history.db-wal'
        shutil.copyfile(source,db);shutil.copyfile(str(source)+'-wal',wal)
        writer.close()
        originals={p:p.read_bytes() for p in (db,wal)}
        _,r=self.scan(db)
        self.assertIn('CTF{committed_wal}',self.flags(r))
        self.assertTrue(any(a['method']=='sqlite-table' and 'WAL' in a['metadata']['snapshot'] for a in r['artifacts']))
        self.assertEqual(originals,{p:p.read_bytes() for p in (db,wal)})
        self.assertFalse(Path(str(db)+'-shm').exists())

    def test_aes_zip_known_password(self):
        self.need('pyzipper')
        import pyzipper
        folder=self.root/'evidence';folder.mkdir()
        path=folder/'a.zip'
        with pyzipper.AESZipFile(str(path),'w',compression=pyzipper.ZIP_DEFLATED,encryption=pyzipper.WZ_AES) as z:
            z.setpassword(b'open-sesame')
            z.writestr('flag.txt',b'CTF{aes_zip}')
        _,r=self.scan(folder,archive_password='open-sesame')
        self.assertIn('CTF{aes_zip}',self.flags(r),r['warnings'])

    def test_7z_encrypted_header_password(self):
        self.need('py7zr')
        import py7zr
        path=self.root/'locked.7z'
        with py7zr.SevenZipFile(path,'w',password='seven-secret',header_encryption=True) as archive:
            archive.writestr(b'CTF{sevenzip}','flag.txt')
        _,r=self.scan(path,archive_password='seven-secret')
        self.assertIn('CTF{sevenzip}',self.flags(r),r['warnings'])

    def test_7z_output_limit(self):
        self.need('py7zr')
        import py7zr
        path=self.root/'large.7z'
        with py7zr.SevenZipFile(path,'w') as archive:
            archive.writestr(b'x'*5000,'large.txt')
        _,r=self.scan(path,max_child_bytes=100)
        self.assertFalse(any(a['method']=='7z-extract' for a in r['artifacts']))
        self.assertTrue(any('child limit' in w for w in r['warnings']))

    def test_rar_stored_extraction(self):
        self.need('rarfile')
        path=self.root/'stored.rar'
        path.write_bytes(rar_stored('flag.txt',b'CTF{rar_member}'))
        _,r=self.scan(path)
        self.assertTrue(any(a['method']=='rar-extract' for a in r['artifacts']),r['warnings'])

    def test_rar_traversal_rejection(self):
        self.need('rarfile')
        path=self.root/'bad.rar'
        path.write_bytes(rar_stored('../escape',b'bad'))
        _,r=self.scan(path)
        self.assertFalse(any(a['method']=='rar-extract' for a in r['artifacts']))
        self.assertTrue(any('unsafe RAR' in w for w in r['warnings']))

    def test_native_fat_deleted_recovery(self):
        path=self.root/'disk.img'
        path.write_bytes(fat_image())
        _,r=self.scan(path,recover_deleted=True)
        children=[a for a in r['artifacts'] if a['method']=='fat-deleted-recovery']
        self.assertEqual(len(children),1,r['warnings'])
        self.assertEqual(Path(children[0]['path']).read_bytes(),b'CTF{native_deleted_fat}')

    @unittest.skipUnless(shutil.which('ffmpeg'),'FFmpeg unavailable')
    def test_mp3_decoding_and_dtmf(self):
        self.need('numpy')
        wav=self.root/'tones.wav';wav.write_bytes(dtmf('12#A'))
        mp3=self.root/'tones.mp3'
        subprocess.run([shutil.which('ffmpeg'),'-v','error','-i',str(wav),str(mp3)],check=True)
        _,r=self.scan(mp3,tools=['ffmpeg'])
        self.assertTrue(any(a['method']=='ffmpeg-audio-decode' for a in r['artifacts']),r['warnings'])
        self.assertTrue(any(f['method']=='dtmf-spectral-peaks' and f['value']=='12#A' for f in r['findings']),r['warnings'])

if __name__=='__main__':unittest.main()
