#!/usr/bin/env python3
#
# Regression tests for the (w)M-Bus plugin's decryption support:
#   - TPL security mode 9 (AES-128-GCM, "legacy" pre-shared key decryption)
#   - DTLS tunnelled in the APL (security mode 13), decrypted via a TLS keylog
#
# The tests run tshark against captures in tests/data with the plugin loaded
# from a throw-away plugin directory and an isolated configuration directory,
# so the user's own Wireshark preferences, keys and installed plugins don't
# influence the result.
#
# Usage:
#   python3 tests/test_decryption.py [--plugin build/mbus-dissector.so] [--tshark tshark] [-v]
#
# SPDX-License-Identifier: GPL-2.0-or-later

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(TESTS_DIR, "data")
REPO_DIR = os.path.dirname(TESTS_DIR)

# Captures
CAP_MODE9 = os.path.join(DATA_DIR, "wmbus-mode9-aes-gcm.pcapng")   # wM-Bus, DLT 149 (wmbus_module)
CAP_DTLS_WIRED = os.path.join(DATA_DIR, "mbus-wired-dtls.pcapng")   # wired M-Bus, exported PDU (udpdump)
CAP_DTLS_WMBUS = os.path.join(DATA_DIR, "wmbus-dtls.pcapng")        # wM-Bus, DLT 149 (wmbus_module)
CAP_DTLS_TWO_SESSIONS = os.path.join(DATA_DIR, "wmbus-dtls-two-sessions.pcapng")  # wM-Bus, two DTLS sessions, same meter
DTLS_KEYLOG = os.path.join(DATA_DIR, "dtls-keylog.txt")

# AES-128 key used by the meters in CAP_MODE9 (the well-known test key).
MODE9_KEY = "11112222333344445555666677778888"
MODE9_KEY_LABEL = "Default Test Key"
WRONG_KEY = "000102030405060708090a0b0c0d0e0f"

# Frames in CAP_MODE9 that are mode 9 encrypted with MODE9_KEY.
MODE9_FRAMES = [1, 52, 54]

USER_DLTS = (
    '"User 1 (DLT=148)","mbus","0","","0",""\n'
    '"User 2 (DLT=149)","wmbus_module","0","","0",""\n'
)

# Set from the command line in main().
PLUGIN_PATH = os.path.join(REPO_DIR, "build", "mbus-dissector.so")
TSHARK = "tshark"


def tshark_version(tshark):
    out = subprocess.run([tshark, "--version"], capture_output=True, text=True, check=True).stdout
    m = re.search(r"TShark \(Wireshark\) (\d+)\.(\d+)", out)
    if not m:
        raise RuntimeError("Could not determine tshark version from: %r" % out.splitlines()[:1])
    return int(m.group(1)), int(m.group(2))


class TsharkEnv:
    """An isolated tshark environment with only our plugin loaded."""

    def __init__(self, tshark, plugin_path):
        self.tshark = tshark
        self.root = tempfile.mkdtemp(prefix="mbus-tests-")
        major, minor = tshark_version(tshark)
        self.plugin_dir = os.path.join(self.root, "plugins")
        epan_dir = os.path.join(self.plugin_dir, "%d-%d" % (major, minor), "epan")
        os.makedirs(epan_dir)
        shutil.copy(plugin_path, os.path.join(epan_dir, "mbus-dissector.so"))
        self.config_dir = os.path.join(self.root, "config")
        os.makedirs(self.config_dir)
        with open(os.path.join(self.config_dir, "user_dlts"), "w") as f:
            f.write(USER_DLTS)

    def cleanup(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def set_mbus_keys(self, keys):
        """keys: list of (hex_key, label). Written to the mbus_pc_keys UAT."""
        path = os.path.join(self.config_dir, "mbus_pc_keys")
        if not keys:
            if os.path.exists(path):
                os.remove(path)
            return
        with open(path, "w") as f:
            for key, label in keys:
                f.write('"%s","Normal","%s"\n' % (key, label))

    def run(self, capture, fields, display_filter=None, keylog=None, two_pass=True):
        cmd = [self.tshark, "-n", "-r", capture]
        if two_pass:
            cmd.append("-2")
        if keylog:
            cmd += ["-o", "tls.keylog_file:" + keylog]
        if display_filter:
            cmd += ["-Y", display_filter]
        cmd += ["-T", "fields", "-E", "separator=\t", "-E", "occurrence=a", "-E", "aggregator=,"]
        for field in fields:
            cmd += ["-e", field]
        env = dict(os.environ)
        env["WIRESHARK_PLUGIN_DIR"] = self.plugin_dir
        env["WIRESHARK_CONFIG_DIR"] = self.config_dir
        proc = subprocess.run(cmd, capture_output=True, text=True, env=env)
        if proc.returncode != 0:
            raise AssertionError("tshark failed (%d): %s\n%s" % (proc.returncode, " ".join(cmd), proc.stderr))
        return [line.split("\t") for line in proc.stdout.splitlines() if line]

    def frames(self, capture, display_filter, **kwargs):
        return [int(row[0]) for row in self.run(capture, ["frame.number"], display_filter, **kwargs)]

    def plugins(self):
        env = dict(os.environ, WIRESHARK_PLUGIN_DIR=self.plugin_dir, WIRESHARK_CONFIG_DIR=self.config_dir)
        return subprocess.run([self.tshark, "-G", "plugins"], capture_output=True, text=True, env=env).stdout


class DecryptionTestCase(unittest.TestCase):
    env = None

    @classmethod
    def setUpClass(cls):
        if not os.path.exists(PLUGIN_PATH):
            raise unittest.SkipTest("plugin not built: %s" % PLUGIN_PATH)
        cls.env = TsharkEnv(TSHARK, PLUGIN_PATH)

    @classmethod
    def tearDownClass(cls):
        if cls.env:
            cls.env.cleanup()

    def setUp(self):
        self.env.set_mbus_keys([])


class TestPluginLoads(DecryptionTestCase):
    def test_plugin_is_loaded(self):
        self.assertIn("mbus-dissector.so", self.env.plugins())

    def test_wireless_capture_is_dissected(self):
        # Every frame must at least reach the wM-Bus dissector via the user DLT.
        all_frames = self.env.frames(CAP_MODE9, None)
        wmbus_frames = self.env.frames(CAP_MODE9, "wmbus")
        self.assertGreater(len(all_frames), 0)
        self.assertEqual(all_frames, wmbus_frames)


class TestMode9AesDecryption(DecryptionTestCase):
    """TPL security mode 9: AES-128-GCM with a pre-configured key."""

    def test_decrypts_with_correct_key(self):
        self.env.set_mbus_keys([(MODE9_KEY, MODE9_KEY_LABEL)])
        rows = self.env.run(CAP_MODE9, ["frame.number", "mbus.sec.decryption_key", "frame.protocols"],
                            "mbus.sec.decryption_key")
        self.assertEqual([int(r[0]) for r in rows], MODE9_FRAMES)
        for frame, label, protocols in rows:
            self.assertEqual(label, MODE9_KEY_LABEL, "frame %s" % frame)
            # The decrypted payload must be handed to the application layer.
            self.assertTrue(protocols.endswith("mbus_tpl:mbus_apl"), "frame %s: %s" % (frame, protocols))

    def test_decrypted_payload_has_records(self):
        self.env.set_mbus_keys([(MODE9_KEY, MODE9_KEY_LABEL)])
        rows = self.env.run(CAP_MODE9, ["frame.number", "_ws.col.info"], "mbus.sec.decryption_key")
        for frame, info in rows:
            self.assertIn("Total Records 2", info, "frame %s" % frame)

    def test_correct_key_found_among_wrong_keys(self):
        self.env.set_mbus_keys([(WRONG_KEY, "Wrong 1"), (MODE9_KEY, MODE9_KEY_LABEL), ("ff" * 16, "Wrong 2")])
        rows = self.env.run(CAP_MODE9, ["frame.number", "mbus.sec.decryption_key"], "mbus.sec.decryption_key")
        self.assertEqual([(int(f), l) for f, l in rows], [(f, MODE9_KEY_LABEL) for f in MODE9_FRAMES])

    def test_not_decrypted_without_key(self):
        self.assertEqual(self.env.frames(CAP_MODE9, "mbus.sec.decryption_key"), [])
        encrypted = self.env.frames(CAP_MODE9, '_ws.expert.message == "Encrypted Payload"')
        for frame in MODE9_FRAMES:
            self.assertIn(frame, encrypted)

    def test_not_decrypted_with_wrong_key(self):
        # GCM tag verification must reject a wrong key instead of producing garbage.
        self.env.set_mbus_keys([(WRONG_KEY, "Wrong")])
        self.assertEqual(self.env.frames(CAP_MODE9, "mbus.sec.decryption_key"), [])
        self.assertEqual(self.env.frames(CAP_MODE9, "mbus_apl and frame.number in {1, 52, 54}"), [])


class DtlsTestMixin:
    capture = None
    client_finished_frame = None   # frame carrying the client's Finished
    server_finished_frame = None   # frame carrying the server's Finished
    app_data_frames = None         # frames whose application data must decrypt
    app_data_protocol = None       # protocol expected on top of the decrypted data

    def test_handshake_completes_without_keylog(self):
        # Sanity check: the full handshake must be dissected even without keys.
        types = self.env.run(self.capture, ["dtls.handshake.type"], "dtls.handshake.type")
        seen = {int(t) for row in types for t in row[0].split(",") if t}
        self.assertTrue({1, 2, 11, 14}.issubset(seen), "handshake types seen: %s" % sorted(seen))

    def test_nothing_decrypted_without_keylog(self):
        self.assertEqual(self.env.frames(self.capture, "dtls.handshake.type == 20"), [])
        self.assertEqual(self.env.frames(self.capture, 'frame.protocols contains "dtls:mbus_apl"'), [])

    def test_client_finished_decrypted(self):
        frames = self.env.frames(self.capture, "dtls.handshake.type == 20", keylog=DTLS_KEYLOG)
        self.assertIn(self.client_finished_frame, frames)

    def test_server_finished_decrypted(self):
        # Only works when the DTLS dissector correctly recognises packets from the
        # server (meter <-> other direction), so it uses the server write key.
        frames = self.env.frames(self.capture, "dtls.handshake.type == 20", keylog=DTLS_KEYLOG)
        self.assertIn(self.server_finished_frame, frames)

    def test_application_data_decrypted(self):
        frames = self.env.frames(self.capture, 'frame.protocols contains "dtls:mbus_apl"', keylog=DTLS_KEYLOG)
        self.assertEqual(frames, self.app_data_frames)

    def test_application_data_dissected(self):
        rows = self.env.run(self.capture, ["frame.number", "frame.protocols"],
                            'frame.protocols contains "dtls:mbus_apl"', keylog=DTLS_KEYLOG)
        for frame, protocols in rows:
            self.assertTrue(protocols.endswith(self.app_data_protocol), "frame %s: %s" % (frame, protocols))

    def test_no_decryption_errors(self):
        rows = self.env.run(self.capture, ["frame.number", "_ws.expert.message"],
                            '_ws.expert.message contains "ecrypt"', keylog=DTLS_KEYLOG)
        self.assertEqual(rows, [])


class TestDtlsWiredMbus(DtlsTestMixin, DecryptionTestCase):
    """DTLS over wired M-Bus (exported PDU from udpdump), meter is the DTLS client."""
    capture = CAP_DTLS_WIRED
    client_finished_frame = 25   # C-field 0x08 (RSP_UD, from meter)
    server_finished_frame = 28   # C-field 0x53 (SND_UD, to meter)
    app_data_frames = [30, 31, 32, 33, 34, 35]  # both directions
    app_data_protocol = "dtls:mbus_apl:data"


class TestDtlsWirelessMbus(DtlsTestMixin, DecryptionTestCase):
    """DTLS over wireless M-Bus (wmbus_module user DLT), with ELL and AFL fragmentation."""
    capture = CAP_DTLS_WMBUS
    client_finished_frame = 35
    server_finished_frame = 36
    app_data_frames = [57, 58, 59, 60, 63, 65, 66]
    app_data_protocol = "dtls:mbus_apl:dsmr6"

    def test_dsmr6_push_messages(self):
        rows = self.env.run(self.capture, ["frame.number", "_ws.col.info"],
                            "dsmr6 and dtls", keylog=DTLS_KEYLOG)
        info = {int(f): i for f, i in rows}
        self.assertIn("Billing Push", info.get(57, ""))
        self.assertIn("Periodic Push", info.get(58, ""))
        self.assertIn("Event Push", info.get(65, ""))


class TestDtlsTwoSessionsSameMeter(DecryptionTestCase):
    """Two consecutive DTLS sessions between the same meter and other device.

    Both sessions share the conversation endpoints. Without starting a new
    conversation for the second session, its epoch 0 handshake is treated as a
    retransmission of the first session and nothing of it is decrypted.
    """
    capture = CAP_DTLS_TWO_SESSIONS
    # ClientHello (twice, before and after the HelloVerifyRequest), ServerHello flight,
    # client flight with Finished, server Finished.
    session1_handshake = [17, 21, 40, 57, 58]
    session2_handshake = [82, 86, 105, 122, 123]
    session1_app_data = [63, 65, 67, 68, 69, 70, 71, 72, 74, 75, 76, 77, 78, 79, 80]
    session2_first_app_data = [128, 130, 131, 132, 133, 134, 135, 136, 139]

    def streams(self, frames):
        flt = "dtls and frame.number in {%s}" % ", ".join(str(f) for f in frames)
        rows = self.env.run(self.capture, ["frame.number", "dtls.stream"], flt, keylog=DTLS_KEYLOG)
        return {int(f): int(s.split(",")[0]) for f, s in rows}

    def test_sessions_are_separate_streams(self):
        s1 = self.streams(self.session1_handshake)
        s2 = self.streams(self.session2_handshake)
        self.assertEqual(sorted(s1), self.session1_handshake)
        self.assertEqual(sorted(s2), self.session2_handshake)
        self.assertEqual(len(set(s1.values())), 1, "session 1 split over streams: %s" % s1)
        self.assertEqual(len(set(s2.values())), 1, "session 2 split over streams: %s" % s2)
        self.assertNotEqual(set(s1.values()), set(s2.values()))

    def test_finished_decrypted_in_both_sessions(self):
        frames = self.env.frames(self.capture, "dtls.handshake.type == 20", keylog=DTLS_KEYLOG)
        self.assertEqual(frames, [57, 58, 122, 123])

    def test_first_session_application_data_decrypted(self):
        frames = self.env.frames(self.capture, 'frame.protocols contains "dtls:mbus_apl"'
                                 ' and frame.number < 82', keylog=DTLS_KEYLOG)
        self.assertEqual(frames, self.session1_app_data)

    def test_second_session_application_data_decrypted(self):
        frames = self.env.frames(self.capture, 'frame.protocols contains "dtls:mbus_apl"'
                                 ' and frame.number >= 82', keylog=DTLS_KEYLOG)
        self.assertEqual(frames[:len(self.session2_first_app_data)], self.session2_first_app_data)
        self.assertGreater(len(frames), 60)

    def test_nothing_left_encrypted(self):
        rows = self.env.run(self.capture, ["frame.number", "_ws.col.info"],
                            '_ws.col.info contains "Application Data" or '
                            '_ws.col.info contains "Encrypted Handshake Message"', keylog=DTLS_KEYLOG)
        self.assertEqual(rows, [])

    def test_csr_exchange_in_second_session(self):
        rows = self.env.run(self.capture, ["frame.number", "_ws.col.info"],
                            "frame.number in {134, 136, 139}", keylog=DTLS_KEYLOG)
        info = {int(f): i for f, i in rows}
        self.assertIn("Generate CSR", info.get(134, ""))
        self.assertIn("Read CSR", info.get(136, ""))
        self.assertIn("Read CSR Response", info.get(139, ""))
        # The CSR in the response must be parsed as PKCS#10.
        self.assertEqual(self.env.frames(self.capture, 'frame.protocols contains "pkcs10"', keylog=DTLS_KEYLOG), [139])


ALL_CAPTURES = [CAP_MODE9, CAP_DTLS_WIRED, CAP_DTLS_WMBUS, CAP_DTLS_TWO_SESSIONS]

# wmbus_module.header.status value for a frame received with an invalid CRC.
WMBUS_STATUS_INVALID_CRC = 5


class TestDissectionSanity(DecryptionTestCase):
    """Every capture, fully decrypted, must dissect without dissector bugs, and a
    frame may only be malformed if the radio module received it with a bad CRC."""

    def setUp(self):
        self.env.set_mbus_keys([(MODE9_KEY, MODE9_KEY_LABEL)])

    def test_no_dissector_bugs(self):
        for capture in ALL_CAPTURES:
            with self.subTest(capture=os.path.basename(capture)):
                rows = self.env.run(capture, ["frame.number", "_ws.col.info"],
                                    '_ws.col.info contains "Dissector bug" or '
                                    '_ws.expert.message contains "failed assertion"', keylog=DTLS_KEYLOG)
                self.assertEqual(rows, [])

    def test_no_malformed_frames_with_valid_crc(self):
        for capture in ALL_CAPTURES:
            with self.subTest(capture=os.path.basename(capture)):
                rows = self.env.run(capture, ["frame.number", "_ws.col.info"],
                                    "_ws.malformed and !(wmbus_module.header.status == %d)"
                                    % WMBUS_STATUS_INVALID_CRC, keylog=DTLS_KEYLOG)
                self.assertEqual(rows, [])

    def test_dlms_ci_field_reaches_dlms_dissector(self):
        # Frame 64 has a CI field in the DLMS range (0x00-0x1F). This requires the
        # DLMS dissector to be registered by the plugin.
        rows = self.env.run(CAP_DTLS_TWO_SESSIONS, ["frame.protocols"], "frame.number == 64")
        self.assertEqual(len(rows), 1)
        self.assertIn("mbus_tpl:mbus_dlms", rows[0][0])


def main():
    global PLUGIN_PATH, TSHARK
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plugin", default=PLUGIN_PATH, help="path to the built plugin (default: %(default)s)")
    parser.add_argument("--tshark", default=os.environ.get("TSHARK", TSHARK), help="tshark binary (default: %(default)s)")
    args, rest = parser.parse_known_args()
    PLUGIN_PATH = os.path.abspath(args.plugin)
    TSHARK = args.tshark
    if shutil.which(TSHARK) is None and not os.path.exists(TSHARK):
        print("tshark not found: %s" % TSHARK, file=sys.stderr)
        return 2
    print("tshark %d.%d, plugin %s" % (tshark_version(TSHARK) + (PLUGIN_PATH,)))
    prog = unittest.main(argv=[sys.argv[0]] + rest, exit=False)
    return 0 if prog.result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
