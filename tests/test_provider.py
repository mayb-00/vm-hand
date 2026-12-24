import ctypes as c
from unittest import TestCase
from unittest.mock import Mock

from vmhand.policy import Denied
from vmhand.provider import connect_only


def provider():
    api = Mock()
    api.VixHost_Connect.return_value = 17
    api.VixJob_GetError.return_value = 0
    api.Vix_GetHandleType.return_value = 2

    def complete(job, ptr):
        c.cast(ptr, c.POINTER(c.c_int))[0] = 1
        return 0

    def host(job, prop, ptr, end):
        c.cast(ptr, c.POINTER(c.c_int))[0] = 25
        return 0

    api.VixJob_CheckCompletion.side_effect = complete
    api.VixJob_Wait.side_effect = host
    return api


class Provider(TestCase):
    def test_host_only_no_auth_or_vm_access(self):
        api = provider()
        connect_only(api)
        api.VixHost_Connect.assert_called_once_with(-1, 3, None, 0, None, None, 0, 0, None, None)
        self.assertEqual([step[0] for step in api.method_calls], [
            'VixHost_Connect', 'VixJob_CheckCompletion', 'VixJob_GetError', 'VixJob_Wait',
            'Vix_GetHandleType', 'Vix_ReleaseHandle', 'VixHost_Disconnect'])
        api.Vix_ReleaseHandle.assert_called_once_with(17)
        api.VixHost_Disconnect.assert_called_once_with(25)

    def test_error_never_calls_wait(self):
        api = provider()
        api.VixJob_GetError.return_value = 1
        with self.assertRaises(Denied):
            connect_only(api)
        api.VixJob_Wait.assert_not_called()
        api.Vix_ReleaseHandle.assert_called_once_with(17)
        api.VixHost_Disconnect.assert_not_called()

    def test_timeout_releases_job(self):
        api = provider()
        api.VixJob_CheckCompletion.side_effect = None
        api.VixJob_CheckCompletion.return_value = 0
        with self.assertRaisesRegex(Denied, 'provider_timeout'):
            connect_only(api, now=iter([0, 11]).__next__)
        api.VixJob_Wait.assert_not_called()
        api.Vix_ReleaseHandle.assert_called_once_with(17)
