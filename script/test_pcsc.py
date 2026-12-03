"""PC/SC transport regressions; all readers and card operations are mocked."""
import unittest
from unittest.mock import Mock, patch

from pn532_communication import CommunicationFactory, PCSCCommunication
from pn532_com import Pn532Com


def make_reader(name, connect_error=None):
    reader = Mock()
    reader.__str__ = Mock(return_value=name)
    if connect_error:
        reader.createConnection.return_value.connect.side_effect = connect_error
    return reader


class PCSCChecks(unittest.TestCase):
    def test_factory_and_addresses(self):
        for address, hint in [('pcsc', ''), ('pcsc:', ''), ('pcsc:ACR122U', 'ACR122U')]:
            with self.subTest(address=address):
                self.assertIsInstance(CommunicationFactory.create_communication(address), PCSCCommunication)
                self.assertEqual(CommunicationFactory.parse_address(address), ('pcsc', hint))
        for address, kind in [('tcp:localhost:1', 'tcp'), ('udp:localhost:1', 'udp'), ('/dev/test', 'serial')]:
            self.assertEqual(CommunicationFactory.parse_address(address)[0], kind)

    def test_empty_reader_list(self):
        with patch('smartcard.System.readers', return_value=[]):
            transport = PCSCCommunication()
            self.assertFalse(transport.open(''))
            self.assertFalse(transport.is_open())

    def test_reader_selection_and_close(self):
        other = make_reader('Other')
        chameleon = make_reader('ACR122U Chameleon')
        with patch('smartcard.System.readers', return_value=[other, chameleon]):
            transport = PCSCCommunication()
            self.assertTrue(transport.open(''))
            chameleon.createConnection.return_value.connect.assert_called_once()
            transport.close()
            self.assertFalse(transport.is_open())
            self.assertTrue(transport.open('chameleon'))
            transport.close()
            self.assertFalse(transport.open('missing'))

    def test_frame_round_trip(self):
        transport = PCSCCommunication()
        transport.connection = Mock()
        transport.connection.transmit.return_value = ([0xD5, 3, 0x32, 1, 6, 7], 0x90, 0)
        frame = Pn532Com().make_data_frame_bytes(2)
        self.assertEqual(transport.write(frame), len(frame))
        transport.connection.transmit.assert_called_once_with([255, 0, 0, 0, 2, 0xD4, 2])
        response = transport.read(3) + transport.read(100)
        self.assertEqual(response[:5], bytes([0, 0, 255, 6, 250]))
        self.assertEqual(response[5:-2], bytes([0xD5, 3, 0x32, 1, 6, 7]))
        self.assertEqual(sum(response[5:-1]) & 255, 0)
        self.assertEqual(transport.read(), b'')

    def test_wakeup_ack_and_unsupported_command(self):
        transport = PCSCCommunication()
        transport.connection = Mock()
        for frame in [bytes.fromhex('550000'), bytes.fromhex('0000ff00ff00')]:
            transport.write(frame)
        transport.connection.transmit.assert_not_called()
        transport.connection.transmit.return_value = ([], 0x6D, 0)
        transport.write(Pn532Com().make_data_frame_bytes(2))
        self.assertEqual(transport.read(100), b'')

    def test_failed_connect_is_closed(self):
        reader = make_reader('ACR122U', RuntimeError('no card'))
        with patch('smartcard.System.readers', return_value=[reader]):
            transport = PCSCCommunication()
            self.assertFalse(transport.open(''))
            self.assertFalse(transport.is_open())
            self.assertEqual(transport.get_connection_info(), 'PC/SC: Not connected')
            reader.createConnection.return_value.disconnect.assert_called_once()
            # A subsequent attempt must connect normally.
            reader.createConnection.return_value.connect.side_effect = None
            self.assertTrue(transport.open(''))
            transport.close()

    def test_full_stack_firmware_command(self):
        reader = make_reader('ACR122U Mock')

        def transmit(apdu):
            command = apdu[6]
            payload = [0x32, 1, 6, 7] if command == 2 else []
            return [0xD5, command + 1] + payload, 0x90, 0

        reader.createConnection.return_value.transmit.side_effect = transmit
        device = Pn532Com()
        with patch('smartcard.System.readers', return_value=[reader]):
            try:
                device.open('pcsc:ACR122U')
                response = device.send_cmd_sync(2, timeout=1)
                self.assertEqual(bytes(response.data), bytes([0x32, 1, 6, 7]))
            finally:
                device.close()


if __name__ == '__main__':
    unittest.main()
