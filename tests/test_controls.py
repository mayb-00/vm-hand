import unittest
from vmhand.controls import decode
from vmhand.policy import Denied


class DiscoveryTests(unittest.TestCase):
    def test_local_sibling_ambiguity(self):
        result=decode(b'VHC1\n1 0 -1 group 1 1\n2 1 0 edit 1 0\n3 0 -1 label 1 1\n4 0 0 button 0 0\n')
        self.assertEqual([n['duplicate'] for n in result],[True,False,True,False])
        self.assertEqual(result[1]['role'],'edit')

    def test_reject_inconsistent_or_sensitive_output(self):
        for rows in (b'',b'1 0 1 edit 1 0',b'1 0 1 password 1 0\n',b'1 0 1 edit 1 0 private\n',
                     b'1 0 2147483648 edit 1 0\n',b'1 0 1 checkbox 1 1\n',b'1 1 1 list 1 0\n',
                     b'1 0 1 label 0 0\n2 1 2 edit 1 0\n',b'1 0 1 group 1 0\n2 0 2 list 1 0\n3 1 3 edit 1 0\n',
                     b''.join(f'{i} {i-1} 0 edit 1 0\n'.encode() for i in range(1,10))):
            with self.subTest(rows=rows),self.assertRaises(Denied):
                decode(b'VHC1\n'+rows)
