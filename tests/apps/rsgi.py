import json
import os
import pathlib

from granian.rsgi import HTTPProtocol, Scope, WebsocketMessageType, WebsocketProtocol


async def info(scope: Scope, protocol: HTTPProtocol):
    protocol.response_bytes(
        200,
        [('content-type', 'application/json')],
        json.dumps(
            {
                'proto': scope.proto,
                'http_version': scope.http_version,
                'rsgi_version': scope.rsgi_version,
                'scheme': scope.scheme,
                'method': scope.method,
                'path': scope.path,
                'query_string': scope.query_string,
                'headers': dict(scope.headers.items()),
                'authority': scope.authority,
            }
        ).encode('utf8'),
    )


async def echo(_, protocol: HTTPProtocol):
    msg = await protocol()
    protocol.response_bytes(200, [('content-type', 'text/plain; charset=utf-8')], msg)


async def echo_stream(_, protocol: HTTPProtocol):
    trx = protocol.response_stream(200, [('content-type', 'text/plain; charset=utf-8')])
    async for msg in protocol:
        await trx.send_bytes(msg)


async def stream(_, protocol: HTTPProtocol):
    trx = protocol.response_stream(200, [('content-type', 'text/plain; charset=utf-8')])
    for _ in range(0, 3):
        await trx.send_bytes(b'test')


#: report-stream backpressure/cancellation fixtures
active_report_streams = 0
report_total_pushes = 0


async def report_stream(_, protocol: HTTPProtocol):
    global active_report_streams, report_total_pushes
    active_report_streams += 1
    trx = protocol.response_stream(
        200,
        [('content-type', 'application/x-ndjson'), ('cache-control', 'no-store')],
    )
    try:
        while True:
            #: a small JSON report, produced indefinitely like a live reporting feed
            report_total_pushes += 1
            await trx.send_bytes(b'{"event":"report"}\n')
    except Exception:
        #: transport closed (client gone / actively cancelled): release this stream only
        pass
    finally:
        active_report_streams -= 1


async def report_status(_, protocol: HTTPProtocol):
    protocol.response_bytes(
        200,
        [('content-type', 'application/json')],
        ('{"active":%d,"pushes":%d}' % (active_report_streams, report_total_pushes)).encode('utf8'),
    )


async def health(_, protocol: HTTPProtocol):
    protocol.response_bytes(200, [('content-type', 'application/json')], b'{"status":"ok"}')


async def file(scope: Scope, protocol: HTTPProtocol):
    path = pathlib.Path.cwd() / 'tests' / 'fixtures' / 'static' / 'media.png'
    protocol.response_file(200, [('content-type', 'image/png'), ('content-length', '95')], str(path))


async def file_range(scope: Scope, protocol: HTTPProtocol):
    file_path = scope.headers.get('file-path')
    range_header: str = scope.headers.get('range')
    start, end = [int(v) for v in range_header.removeprefix('bytes=').split('-')]
    file_size = os.stat(file_path).st_size
    if start >= file_size:
        return protocol.response_empty(416, [('content-range', f'bytes */{file_size}'), ('4xx-reason', 'out')])
    if end >= file_size:
        end = file_size - 1

    headers = [
        ('content-type', 'text/plain'),
        ('content-length', f'{end - start + 1}'),
        ('content-range', f'bytes {start}-{end}/{file_size}'),
    ]
    try:
        protocol.response_file_range(206, headers, file_path, start, end + 1)
    except ValueError:
        protocol.response_empty(416, [('content-range', f'bytes */{file_size}'), ('4xx-reason', 'invalid')])


async def ws_reject(_, protocol: WebsocketProtocol):
    protocol.close(403)


async def ws_info(scope: Scope, protocol: WebsocketProtocol):
    trx = await protocol.accept()

    await trx.send_str(
        json.dumps(
            {
                'proto': scope.proto,
                'http_version': scope.http_version,
                'rsgi_version': scope.rsgi_version,
                'scheme': scope.scheme,
                'method': scope.method,
                'path': scope.path,
                'query_string': scope.query_string,
                'headers': dict(scope.headers.items()),
                'authority': scope.authority,
            }
        )
    )
    while True:
        message = await trx.receive()
        if message.kind == WebsocketMessageType.close:
            break

    protocol.close()


async def ws_echo(_, protocol: WebsocketProtocol):
    trx = await protocol.accept()

    while True:
        message = await trx.receive()
        if message.kind == WebsocketMessageType.close:
            break
        elif message.kind == WebsocketMessageType.bytes:
            await trx.send_bytes(message.data)
        else:
            await trx.send_str(message.data)

    protocol.close()


async def ws_push(_, protocol: WebsocketProtocol):
    trx = await protocol.accept()

    try:
        while True:
            await trx.send_str('ping')
    except Exception:
        pass

    protocol.close()


async def err_app(scope: Scope, protocol: HTTPProtocol):
    1 / 0


def app(scope, protocol):
    return {
        '/info': info,
        '/echo': echo,
        '/echos': echo_stream,
        '/file': file,
        '/file_range': file_range,
        '/stream': stream,
        '/report': report_stream,
        '/report_status': report_status,
        '/health': health,
        '/ws_reject': ws_reject,
        '/ws_info': ws_info,
        '/ws_echo': ws_echo,
        '/ws_push': ws_push,
        '/err_app': err_app,
    }[scope.path](scope, protocol)
