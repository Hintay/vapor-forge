#!/usr/bin/env python3
"""Synthetic UserGameStats schemas for the Steam differential test.

Each file isolates one edge case of Steam's schema loader (stat id range,
type resolution, bit range, key case, integer parsing, hidden flags, blank
names, duplicates). They are generated here, so no Valve data is involved.

Usage: synthetic_schemas.py <out_dir>
Writes UserGameStatsSchema_<appid>.bin with app ids from 9990000.
"""
import os
import struct
import sys

def obj(k, body): return b'\x00'+k.encode()+b'\x00'+b''.join(body)+b'\x08'
def s(k, v): return b'\x01'+k.encode()+b'\x00'+(v if isinstance(v,bytes) else v.encode())+b'\x00'
def i(k, v): return b'\x02'+k.encode()+b'\x00'+struct.pack('<i', v)
def ach(bit, name, hidden=None, display_name=('english','Name'), desc=None, extra=()):
    disp=[obj('name',[s(display_name[0],display_name[1])])] if display_name else []
    if desc: disp.append(obj('desc',[s(l,v) for l,v in desc]))
    if hidden is not None: disp.append(hidden)
    body=[s('name',name)] if name is not None else []
    body.append(obj('display',disp)); body+=list(extra)
    return obj(str(bit), body)
def stat(key, typ, bits=None, name=None):
    body=[typ] if typ is not None else []
    if name: body.append(s('name',name))
    if bits is not None: body.append(obj('bits',bits))
    return obj(key, body)
def doc(app, stats): return obj(str(app),[s('gamename','synthetic'),i('version',1),obj('stats',stats)])+b'\x08'
T4 = i('type', 4)
cases = {
 'control': [stat('1',T4,[ach(0,'A0'),ach(1,'A1')])],
 'bits_on_int': [stat('1',i('type',1),[ach(0,'B0')],name='S1'), stat('2',T4,[ach(0,'B1')])],
 'type4_no_bits': [stat('1',T4,None,name='S1'), stat('2',T4,[ach(0,'C0')])],
 'type_names': [stat('1',s('type','achievements'),[ach(0,'D0')]), stat('2',s('type','Achievements'),[ach(0,'D1')]), stat('3',s('type','4'),[ach(0,'D2')]), stat('4',s('type','INT'),None,name='S4'), stat('5',s('type','4abc'),[ach(0,'D3')]), stat('6',s('type','bogus'),[ach(0,'D4')])],
 'big_id': [stat('65535',T4,[ach(0,'E0')]), stat('65536',T4,[ach(0,'E1')]), stat('70000',T4,[ach(0,'E2')]), stat('3',T4,[ach(0,'E3')])],
 'stat_keys': [stat('12abc',T4,[ach(0,'F0')]), stat('abc',T4,[ach(0,'F1')]), stat('-1',T4,[ach(0,'F2')]), stat(' 7',T4,[ach(0,'F3')]), stat('0',T4,[ach(0,'F4')])],
 'high_bits': [stat('1',T4,[ach(0,'G0'),ach(31,'G31'),ach(32,'G32'),ach(40,'G40'),ach(-1,'Gm1')])],
 'bit_keys': [stat('1',T4,[ach('a','H_a'),ach('2x','H_2x'),ach(' 3','H_s3'),ach('04','H_04')])],
 'blank_names': [stat('1',T4,[ach(0,''),ach(1,' '),ach(2,'I2'),ach(3,None)])],
 'duplicates': [stat('1',T4,[ach(0,'J'),ach(1,'J')]), stat('2',T4,[ach(0,'J')]), stat('3',T4,[ach(0,'K'),ach(0,'K2')])],
 'hidden': [stat('1',T4,[ach(0,'L0',s('hidden','true')),ach(1,'L1',s('hidden','1')),ach(2,'L2',i('hidden',1)),ach(3,'L3',s('hidden','yes')),ach(4,'L4',s('hidden','0')),ach(5,'L5',s('hidden',' 1')),ach(6,'L6',s('hidden','2'))])],
 'no_display_name': [stat('1',T4,[ach(0,'M0',display_name=None),ach(1,'M1',display_name=('english','')),ach(2,'M2',display_name=('french','Fr only')),ach(3,'M3',display_name=('english',' '))])],
 'no_type': [stat('1',None,[ach(0,'N0')])],
 'key_case': [obj('1',[i('TYPE',4), obj('Bits',[obj('0',[s('NAME','P0'), obj('Display',[obj('Name',[s('English','Upper')]), s('Hidden','1')])])])]), obj('2',[s('Type','int'), s('Name','S2')])],
 'numeric_text': [stat('1',s('type',' 4'),[ach(0,'Q0')]), stat('2',s('type','int '),None,name='S2'), stat('+3',T4,[ach(0,'Q3')]), stat('4',T4,[ach('+1','Q41'), ach(0,'Q40',s('hidden','+1'))]), stat('5',s('type','+4'),[ach(0,'Q5')])],
}


def main():
    out_dir = sys.argv[1]
    os.makedirs(out_dir, exist_ok=True)
    for n, (name, stats) in enumerate(cases.items()):
        app = 9990000 + n
        with open(os.path.join(out_dir, f"UserGameStatsSchema_{app}.bin"), "wb") as f:
            f.write(doc(app, stats))
        print(app, name)


if __name__ == "__main__":
    main()
