import asyncio
from pathlib import Path
import sys
import unittest
from unittest.mock import AsyncMock,patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from core.sources.ippure import IPPureSource
from core.sources.xbuding import XBudingSource
from core.clash_api import ClashController

class IPv4PolicyTests(unittest.IsolatedAsyncioTestCase):
    async def test_controller_dns_error_distinguishes_timeout_without_exposing_upstream(self):
        async def reply(reader,writer):
            await reader.readuntil(b'\r\n\r\n')
            writer.write(b'HTTP/1.1 500 Error\r\nConnection: close\r\n\r\n'
                         b'{"message":"https://resolver.invalid/private-token: context deadline exceeded"}')
            await writer.drain()
            writer.close()
            await writer.wait_closed()
        server = await asyncio.start_server(reply,'127.0.0.1',0)
        async with server:
            controller = ClashController(f'http://127.0.0.1:{server.sockets[0].getsockname()[1]}')
            with self.assertRaisesRegex(RuntimeError,'HTTP 500.*超时') as error:
                await controller.resolve_ipv4('probe.invalid')
            self.assertNotIn('private-token',str(error.exception))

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
            for cls,host in [(IPPureSource,'my.ippure.com'),(XBudingSource,'ip.xbuding.com')]:
                resolver=AsyncMock(return_value='1.1.1.1')
                result=await cls(resolver=resolver).check(f'http://127.0.0.1:{port}')
                resolver.assert_awaited_once_with(host)
                self.assertTrue(result['error'])
            self.assertEqual(seen,['CONNECT 1.1.1.1:443 HTTP/1.1']*2)
        finally:server.close();await server.wait_closed()

    async def test_ipv6_resolution_is_rejected_without_request_or_fallback(self):
        source=IPPureSource(resolver=AsyncMock(return_value='2606:4700::1111'))
        with patch('core.sources.base.AsyncSession') as session:
            result=await source.check('http://127.0.0.1:1')
        session.assert_not_called()
        self.assertEqual(result['error_kind'],'dns')
        source.resolver.assert_awaited_once()

if __name__=='__main__':unittest.main()
