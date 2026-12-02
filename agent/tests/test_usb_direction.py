"""Removable-media transfer direction (v9.38.x): true read/write from the block
device's I/O counters when available, falling back to used-space growth (writes)."""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from collectors import usb_collector as UC   # noqa: E402

MB = 1024 * 1024


def make_collector(captured):
    return UC.USBCollector(
        dispatch=lambda ev, mi=None: captured.append(ev),
        machine_info={"hostname": "t"},
        transfer_threshold_bytes=MB,
    )


class DevIoKey(unittest.TestCase):
    def test_linux_partition_to_disk(self):
        with mock.patch.object(UC, "OS", "Linux"):
            self.assertEqual(UC.USBCollector._dev_io_key("/dev/sda1"), "sda")
            self.assertEqual(UC.USBCollector._dev_io_key("/dev/nvme0n1p1"), "nvme0n1")
            self.assertEqual(UC.USBCollector._dev_io_key("/dev/mmcblk0p1"), "mmcblk0")

    def test_windows_has_no_key(self):
        with mock.patch.object(UC, "OS", "Windows"):
            self.assertIsNone(UC.USBCollector._dev_io_key("E:\\"))


class TransferDirection(unittest.TestCase):
    def setUp(self):
        self.events = []
        self.c = make_collector(self.events)
        self.snap = {"mountpoint": "/mnt/usb", "device": "/dev/sdb1", "used_bytes": 100 * MB,
                     "size_bytes": 8000 * MB, "label": "STICK"}

    def _transfers(self):
        return [e for e in self.events if e.get("action") == "usb_data_transfer"]

    def test_write_direction_from_io_counters(self):
        # base (0,0) at connect; then 5 MB written, 0 read -> computer -> USB
        with mock.patch.object(self.c, "_dev_io", side_effect=[(0, 0), (0, 5 * MB)]):
            self.c._track(self.snap)
            self.c._check_transfer(self.snap, {})
        t = self._transfers()
        self.assertEqual(len(t), 1)
        self.assertEqual(t[0]["usb_transfer_direction"], "to_device")
        self.assertGreaterEqual(t[0]["usb_transfer_delta_bytes"], MB)

    def test_read_direction_from_io_counters(self):
        # 6 MB read, 0 written -> USB -> computer (the case the old code could never see)
        with mock.patch.object(self.c, "_dev_io", side_effect=[(0, 0), (6 * MB, 0)]):
            self.c._track(self.snap)
            self.c._check_transfer(self.snap, {})
        t = self._transfers()
        self.assertEqual(len(t), 1)
        self.assertEqual(t[0]["usb_transfer_direction"], "from_device")

    def test_used_bytes_fallback_is_a_write(self):
        # no I/O counters (Windows / unmapped): used-space grew by 4 MB -> write
        base = dict(self.snap, used_bytes=100 * MB)
        grown = dict(self.snap, used_bytes=104 * MB)
        with mock.patch.object(self.c, "_dev_io", return_value=None):
            self.c._track(base)
            self.c._check_transfer(grown, {})
        t = self._transfers()
        self.assertEqual(len(t), 1)
        self.assertEqual(t[0]["usb_transfer_direction"], "to_device")


if __name__ == "__main__":
    unittest.main()
