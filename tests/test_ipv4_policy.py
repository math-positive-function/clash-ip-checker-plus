import asyncio
from pathlib import Path
import sys
import unittest
from unittest.mock import AsyncMock,patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from core.sources.ippure import IPPureSource
from core.sources.ping0 import Ping0Source

class IPv4PolicyTests(unittest.IsolatedAsyncioTestCase):
    async def test_both_sources_connect_to_ipv4_once_with_original_url_unchanged(self):
        seen=[]
        async def proxy(reader,writer):
            try:
                header=await asyncio.wait_for(reader.readuntil(b'\r\n\r\n'),3)
                seen.append(header.split(b'\r\n',1)[0].decode())
                writer.write(b'HTTP/1.1 502 Test proxy\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
                await writer.drain()
            finally:
                writer.close();await writer.wait_closed()
        server=await asyncio.start_server(proxy,'127.0.0.1',0)
        port=server.sockets[0].getsockname()[1]
        try:
            for cls,host in [(IPPureSource,'my.ippure.com'),(Ping0Source,'ping0.cc')]:
                resolver=AsyncMock(return_value='1.1.1.1')
                result=await cls(resolver=resolver).check(f'http://127.0.0.1:{port}')
                resolver.assert_awaited_once_with(host)
                self.assertTrue(result['error'])
            self.assertEqual(seen,['CONNECT 1.1.1.1:443 HTTP/1.1']*2)
        finally:server.close();await server.wait_closed()

    async def test_ipv6_resolution_is_rejected_without_request_or_fallback(self):
        source=IPPureSource(resolver=AsyncMock(return_value='2606:4700::1111'))
        with patch('core.sources.ippure.AsyncSession') as session:
            result=await source.check('http://127.0.0.1:1')
        session.assert_not_called()
        self.assertEqual(result['error_kind'],'dns')
        source.resolver.assert_awaited_once()

if __name__=='__main__':unittest.main()
