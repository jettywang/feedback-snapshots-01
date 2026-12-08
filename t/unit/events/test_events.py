import socket
import threading
from unittest.mock import Mock, call

import pytest

from celery.events import Event
from celery.events.dispatcher import EventDispatcher
from celery.events.receiver import CLIENT_CLOCK_SKEW
from celery.exceptions import ImproperlyConfigured


class MockProducer:

    raise_on_publish = False

    def __init__(self, *args, **kwargs):
        self.sent = []

    def publish(self, msg, *args, **kwargs):
        if self.raise_on_publish:
            raise KeyError()
        self.sent.append(msg)

    def close(self):
        pass

    def has_event(self, kind):
        for event in self.sent:
            if event['type'] == kind:
                return event
        return False


def test_Event():
    event = Event('world war II')
    assert event['type'] == 'world war II'
    assert event['timestamp']


class test_EventDispatcher:

    def test_redis_uses_fanout_exchange(self):
        self.app.connection = Mock()
        conn = self.app.connection.return_value = Mock()
        conn.transport.driver_type = 'redis'

        dispatcher = self.app.events.Dispatcher(conn, enabled=False)
        assert dispatcher.exchange.type == 'fanout'

    def test_others_use_topic_exchange(self):
        self.app.connection = Mock()
        conn = self.app.connection.return_value = Mock()
        conn.transport.driver_type = 'amqp'
        dispatcher = self.app.events.Dispatcher(conn, enabled=False)
        assert dispatcher.exchange.type == 'topic'

    def test_takes_channel_connection(self):
        x = self.app.events.Dispatcher(channel=Mock())
        assert x.connection is x.channel.connection.client

    def test_sql_transports_disabled(self):
        conn = Mock()
        conn.transport.driver_type = 'sql'
        x = self.app.events.Dispatcher(connection=conn)
        assert not x.enabled

    def test_send(self):
        producer = MockProducer()
        producer.connection = self.app.connection_for_write()
        connection = Mock()
        connection.transport.driver_type = 'amqp'
        eventer = self.app.events.Dispatcher(connection, enabled=False,
                                             buffer_while_offline=False)
        eventer.producer = producer
        eventer.enabled = True
        eventer.send('World War II', ended=True)
        assert producer.has_event('World War II')
        eventer.enabled = False
        eventer.send('World War III')
        assert not producer.has_event('World War III')

        evs = ('Event 1', 'Event 2', 'Event 3')
        eventer.enabled = True
        eventer.producer.raise_on_publish = True
        eventer.buffer_while_offline = False
        with pytest.raises(KeyError):
            eventer.send('Event X')
        eventer.buffer_while_offline = True
        for ev in evs:
            eventer.send(ev)
        eventer.producer.raise_on_publish = False
        eventer.flush()
        for ev in evs:
            assert producer.has_event(ev)
        eventer.flush()

    def test_send_buffer_group(self):
        buf_received = [None]
        producer = MockProducer()
        producer.connection = self.app.connection_for_write()
        connection = Mock()
        connection.transport.driver_type = 'amqp'
        eventer = self.app.events.Dispatcher(
            connection, enabled=False,
            buffer_group={'task'}, buffer_limit=2,
        )
        eventer.producer = producer
        eventer.enabled = True
        eventer._publish = Mock(name='_publish')

        def on_eventer_publish(events, *args, **kwargs):
            buf_received[0] = list(events)
        eventer._publish.side_effect = on_eventer_publish
        assert not eventer._group_buffer['task']
        eventer.on_send_buffered = Mock(name='on_send_buffered')
        eventer.send('task-received', uuid=1)
        prev_buffer = eventer._group_buffer['task']
        assert eventer._group_buffer['task']
        eventer.on_send_buffered.assert_called_with()
        eventer.send('task-received', uuid=1)
        assert not eventer._group_buffer['task']
        eventer._publish.assert_has_calls([
            call(buf_received[0], eventer.producer, 'task.multi'),
        ])
        # clear in place
        assert eventer._group_buffer['task'] is prev_buffer
        assert len(buf_received[0]) == 2
        eventer.on_send_buffered = None
        eventer.send('task-received', uuid=1)

    def test_flush_no_groups_no_errors(self):
        eventer = self.app.events.Dispatcher(Mock())
        eventer.flush(errors=False, groups=False)

    @pytest.mark.parametrize('flush_kwargs', [
        {'groups': False},
        {'errors': False},
    ])
    def test_flush_after_close_is_noop(self, flush_kwargs):
        connection = Mock()
        connection.transport.driver_type = 'amqp'
        eventer = self.app.events.Dispatcher(connection, enabled=False)
        eventer._publish = Mock()
        error_event = Event('worker-heartbeat')
        group_event = Event('task-received', uuid='buffered-task')
        eventer._outbound_buffer.append((error_event, 'worker.heartbeat'))
        eventer._group_buffer['task'].append(group_event)

        eventer.close()
        eventer.flush(**flush_kwargs)

        eventer._publish.assert_not_called()
        assert list(eventer._outbound_buffer) == [
            (error_event, 'worker.heartbeat'),
        ]
        assert eventer._group_buffer['task'] == [group_event]

        eventer.enable()
        eventer.flush()

        assert eventer._publish.call_args_list == [
            call(error_event, eventer.producer, 'worker.heartbeat'),
            call([group_event], eventer.producer, 'task.multi'),
        ]
        assert not eventer._outbound_buffer
        assert not eventer._group_buffer['task']

    def test_send_skipped_after_close_when_producer_is_none(self):
        # Regression for #10273. After close() during a broker reconnect
        # the dispatcher's producer is cleared but ``enabled`` stays True,
        # so stale heartbeat timers still call send(). That must be a
        # no-op, not an AttributeError buffered into _outbound_buffer.
        connection = Mock()
        connection.transport.driver_type = 'amqp'
        eventer = self.app.events.Dispatcher(connection, enabled=False,
                                             buffer_while_offline=True)
        eventer.enabled = True
        eventer.producer = None
        eventer.send('worker-heartbeat')
        assert len(eventer._outbound_buffer) == 0

    def test_buffered_entries_do_not_retain_exception(self):
        # Follow-up for #10273. The buffer used to hold
        # (event, routing_key, exc); the retained exception kept its
        # traceback and ~6 frames alive per failed publish, leaking
        # hundreds of MiB in long-lived workers. flush() already
        # discards the exception, so the entry is now 2-tuple only.
        producer = MockProducer()
        producer.connection = self.app.connection_for_write()
        producer.raise_on_publish = True
        connection = Mock()
        connection.transport.driver_type = 'amqp'
        eventer = self.app.events.Dispatcher(connection, enabled=False,
                                             buffer_while_offline=True)
        eventer.producer = producer
        eventer.enabled = True
        eventer.send('task-received', uuid=1)
        assert len(eventer._outbound_buffer) == 1
        entry = eventer._outbound_buffer[0]
        assert len(entry) == 2
        event, routing_key = entry
        assert routing_key == 'task.received'
        assert event['type'] == 'task-received'

    def test_flush_replays_buffered_entries_after_tuple_shape_change(self):
        # flush() must still successfully replay events buffered during
        # an outage once the producer is restored. Guards the unpack
        # change in flush() against regressions.
        producer = MockProducer()
        producer.connection = self.app.connection_for_write()
        producer.raise_on_publish = True
        connection = Mock()
        connection.transport.driver_type = 'amqp'
        eventer = self.app.events.Dispatcher(connection, enabled=False,
                                             buffer_while_offline=True)
        eventer.producer = producer
        eventer.enabled = True
        for name in ('Event 1', 'Event 2', 'Event 3'):
            eventer.send(name)
        assert len(eventer._outbound_buffer) == 3
        producer.raise_on_publish = False
        eventer.flush()
        for name in ('Event 1', 'Event 2', 'Event 3'):
            assert producer.has_event(name)
        assert len(eventer._outbound_buffer) == 0

    def test_flush_rebuffers_events_when_republish_fails(self):
        producer = MockProducer()
        producer.connection = self.app.connection_for_write()
        producer.raise_on_publish = True
        connection = Mock()
        connection.transport.driver_type = 'amqp'
        eventer = self.app.events.Dispatcher(connection, enabled=False,
                                             buffer_while_offline=True)
        eventer.producer = producer
        eventer.enabled = True
        eventer.send('Event 1')
        assert len(eventer._outbound_buffer) == 1

        eventer.flush()
        assert len(eventer._outbound_buffer) == 1

        producer.raise_on_publish = False
        eventer.flush()
        assert producer.has_event('Event 1')
        assert len(eventer._outbound_buffer) == 0

    def test_flush_rebuffers_group_events_when_publish_fails(self):
        producer = MockProducer()
        producer.connection = self.app.connection_for_write()
        producer.raise_on_publish = True
        connection = Mock()
        connection.transport.driver_type = 'amqp'
        eventer = self.app.events.Dispatcher(connection, enabled=False,
                                             buffer_while_offline=True,
                                             buffer_group={'task'})
        eventer.producer = producer
        eventer.enabled = True
        eventer.send('task-received', uuid=1)
        assert len(eventer._group_buffer['task']) == 1

        eventer.flush()
        assert len(eventer._outbound_buffer) == 1
        batch, routing_key = eventer._outbound_buffer[0]
        assert routing_key == 'task.multi'
        assert len(batch) == 1

        producer.raise_on_publish = False
        eventer.flush()
        assert len(eventer._outbound_buffer) == 0
        assert [event['uuid'] for batch in producer.sent for event in batch] == [1]

    def test_flush_keeps_group_events_when_publish_raises(self):
        # With buffer_while_offline off, _publish re-raises instead of
        # re-buffering. The live group buffer must only be cleared after a
        # successful publish, otherwise the events are lost when it raises.
        producer = MockProducer()
        producer.connection = self.app.connection_for_write()
        producer.raise_on_publish = True
        connection = Mock()
        connection.transport.driver_type = 'amqp'
        eventer = self.app.events.Dispatcher(connection, enabled=False,
                                             buffer_while_offline=False,
                                             buffer_group={'task'})
        eventer.producer = producer
        eventer.enabled = True
        eventer.send('task-received', uuid=1)
        eventer.send('task-received', uuid=2)
        assert len(eventer._group_buffer['task']) == 2

        with pytest.raises(KeyError):
            eventer.flush()
        # events stay buffered for the next flush instead of being dropped
        assert len(eventer._group_buffer['task']) == 2
        assert len(eventer._outbound_buffer) == 0

        producer.raise_on_publish = False
        eventer.flush()
        assert [event['uuid'] for batch in producer.sent for event in batch] == [1, 2]
        assert not eventer._group_buffer['task']

    def test_flush_keeps_group_events_appended_during_publish(self):
        eventer = self.app.events.Dispatcher(Mock(), enabled=False,
                                             buffer_group={'task'})
        buffer = eventer._group_buffer['task']
        buffer.extend(['first', 'second'])
        published = []

        def publish_then_append(batch, producer, routing_key):
            published.extend(batch)
            buffer.append('during-publish')

        eventer._publish = publish_then_append
        eventer.flush()

        assert published == ['first', 'second']
        assert buffer == ['during-publish']

    def test_flush_keeps_events_appended_during_failed_publish(self):
        eventer = self.app.events.Dispatcher(Mock(), enabled=False,
                                             buffer_group={'task'})
        buffer = eventer._group_buffer['task']
        buffer.extend(['first', 'second'])

        def append_then_raise(batch, producer, routing_key):
            buffer.append('during-publish')
            raise KeyError()

        eventer._publish = append_then_raise
        with pytest.raises(KeyError):
            eventer.flush()

        assert buffer == ['first', 'second', 'during-publish']

    def test_enter_exit(self):
        with self.app.connection_for_write() as conn:
            d = self.app.events.Dispatcher(conn)
            d.close = Mock()
            with d as _d:
                assert _d
            d.close.assert_called_with()

    @pytest.mark.parametrize('explicit_producer', [False, True])
    def test_close_waits_for_in_flight_publish(self, explicit_producer):
        publish_started = threading.Event()
        finish_publish = threading.Event()
        close_started = threading.Event()
        close_finished = threading.Event()
        errors = []

        class BlockingProducer(MockProducer):
            def publish(self, msg, *args, **kwargs):
                publish_started.set()
                if not finish_publish.wait(5):
                    raise TimeoutError('publish was not allowed to finish')
                super().publish(msg, *args, **kwargs)

        producer = BlockingProducer()
        connection = Mock()
        connection.transport.driver_type = 'amqp'
        eventer = EventDispatcher(connection, enabled=False,
                                  buffer_while_offline=False, app=self.app)
        eventer.producer = producer
        eventer.enabled = True

        def send():
            try:
                if explicit_producer:
                    eventer.publish('task-sent', {}, producer)
                else:
                    eventer.send('task-sent')
            except Exception as exc:  # pragma: no cover - asserted below
                errors.append(exc)

        def close():
            close_started.set()
            try:
                eventer.close()
            except Exception as exc:  # pragma: no cover - asserted below
                errors.append(exc)
            finally:
                close_finished.set()

        publisher = threading.Thread(target=send)
        publisher.start()
        assert publish_started.wait(5)

        closer = threading.Thread(target=close)
        closer.start()
        assert close_started.wait(5)
        close_was_blocked = not close_finished.wait(0.1)

        finish_publish.set()
        publisher.join(5)
        closer.join(5)

        assert close_was_blocked
        assert not publisher.is_alive()
        assert not closer.is_alive()
        assert not errors
        assert producer.has_event('task-sent')
        assert eventer.producer is None

    def test_close_prevents_send_prepared_before_shutdown(self):
        event_started = threading.Event()
        finish_event = threading.Event()
        errors = []
        producer = MockProducer()
        connection = Mock()
        connection.transport.driver_type = 'amqp'
        eventer = EventDispatcher(connection, enabled=False,
                                  buffer_while_offline=False, app=self.app)
        eventer.producer = producer
        eventer.enabled = True

        def blocking_event(*args, **kwargs):
            event_started.set()
            if not finish_event.wait(5):
                raise TimeoutError('event creation was not allowed to finish')
            return Event(*args, **kwargs)

        def publish():
            try:
                eventer.send('task-sent', Event=blocking_event)
            except Exception as exc:  # pragma: no cover - asserted below
                errors.append(exc)

        publisher = threading.Thread(target=publish)
        publisher.start()
        assert event_started.wait(5)

        eventer.close()
        finish_event.set()
        publisher.join(5)

        assert not publisher.is_alive()
        assert not errors
        assert not producer.sent

    def test_publish_with_explicit_producer_after_close(self):
        connection = Mock()
        connection.transport.driver_type = 'amqp'
        eventer = EventDispatcher(connection, enabled=False,
                                  buffer_while_offline=False, app=self.app)
        own_producer = eventer.producer = MockProducer()
        eventer.enabled = True
        producer = MockProducer()

        eventer.close()
        eventer.publish('task-sent', {'uuid': 'caller-task'}, producer)
        eventer.send('task-sent', uuid='dispatcher-task')

        event = producer.has_event('task-sent')
        assert event
        assert event['uuid'] == 'caller-task'
        assert not own_producer.sent
        assert eventer.producer is None

    def test_enable_reopens_closed_dispatcher(self):
        connection = Mock()
        connection.transport.driver_type = 'amqp'
        eventer = EventDispatcher(connection, enabled=False, app=self.app)

        eventer.close()
        assert eventer._closed
        assert eventer.producer is None

        eventer.enable()
        assert eventer.enabled
        assert not eventer._closed
        assert eventer.producer is not None
        eventer.close()

    def test_enable_disable_callbacks(self):
        on_enable = Mock()
        on_disable = Mock()
        with self.app.connection_for_write() as conn:
            with self.app.events.Dispatcher(conn, enabled=False) as d:
                d.on_enabled.add(on_enable)
                d.on_disabled.add(on_disable)
                d.enable()
                on_enable.assert_called_with()
                d.disable()
                on_disable.assert_called_with()

    def test_enabled_disable(self):
        connection = self.app.connection_for_write()
        channel = connection.channel()
        try:
            dispatcher = self.app.events.Dispatcher(connection,
                                                    enabled=True)
            dispatcher2 = self.app.events.Dispatcher(connection,
                                                     enabled=True,
                                                     channel=channel)
            assert dispatcher.enabled
            assert dispatcher.producer.channel
            assert (dispatcher.producer.serializer ==
                    self.app.conf.event_serializer)

            created_channel = dispatcher.producer.channel
            dispatcher.disable()
            dispatcher.disable()  # Disable with no active producer
            dispatcher2.disable()
            assert not dispatcher.enabled
            assert dispatcher.producer is None
            # does not close manually provided channel
            assert not dispatcher2.channel.closed

            dispatcher.enable()
            assert dispatcher.enabled
            assert dispatcher.producer

            # XXX test compat attribute
            assert dispatcher.publisher is dispatcher.producer
            prev, dispatcher.publisher = dispatcher.producer, 42
            try:
                assert dispatcher.producer == 42
            finally:
                dispatcher.producer = prev
        finally:
            channel.close()
            connection.close()
        assert created_channel.closed


class test_EventReceiver:

    def test_process(self):
        message = {'type': 'world-war'}

        got_event = [False]

        def my_handler(event):
            got_event[0] = True

        connection = Mock()
        connection.transport_cls = 'memory'
        r = self.app.events.Receiver(
            connection,
            handlers={'world-war': my_handler},
            node_id='celery.tests',
        )
        r._receive(message, object())
        assert got_event[0]

    def test_accept_argument(self):
        r = self.app.events.Receiver(Mock(), accept={'app/foo'})
        assert r.accept == {'app/foo'}

    def test_event_queue_prefix__default(self):
        r = self.app.events.Receiver(Mock())
        assert r.queue.name.startswith('celeryev.')

    def test_event_queue_prefix__setting(self):
        self.app.conf.event_queue_prefix = 'eventq'
        r = self.app.events.Receiver(Mock())
        assert r.queue.name.startswith('eventq.')

    def test_event_queue_prefix__argument(self):
        r = self.app.events.Receiver(Mock(), queue_prefix='fooq')
        assert r.queue.name.startswith('fooq.')

    def test_event_exchange__default(self):
        r = self.app.events.Receiver(Mock())
        assert r.exchange.name == 'celeryev'

    def test_event_exchange__setting(self):
        self.app.conf.event_exchange = 'exchange_ev'
        r = self.app.events.Receiver(Mock())
        assert r.exchange.name == 'exchange_ev'

    def test_catch_all_event(self):
        message = {'type': 'world-war'}
        got_event = [False]

        def my_handler(event):
            got_event[0] = True

        connection = Mock()
        connection.transport_cls = 'memory'
        r = self.app.events.Receiver(connection, node_id='celery.tests')
        r.handlers['*'] = my_handler
        r._receive(message, object())
        assert got_event[0]

    def test_itercapture(self):
        connection = self.app.connection_for_write()
        try:
            r = self.app.events.Receiver(connection, node_id='celery.tests')
            it = r.itercapture(timeout=0.0001, wakeup=False)

            with pytest.raises(socket.timeout):
                next(it)

            with pytest.raises(socket.timeout):
                r.capture(timeout=0.00001)
        finally:
            connection.close()

    def test_event_from_message_localize_disabled(self):
        r = self.app.events.Receiver(Mock(), node_id='celery.tests')
        r.adjust_clock = Mock()
        ts_adjust = Mock()

        r.event_from_message(
            {'type': 'worker-online', 'clock': 313},
            localize=False,
            adjust_timestamp=ts_adjust,
        )
        ts_adjust.assert_not_called()
        r.adjust_clock.assert_called_with(313)

    def test_event_from_message_clock_from_client(self):
        r = self.app.events.Receiver(Mock(), node_id='celery.tests')
        r.clock.value = 302
        r.adjust_clock = Mock()

        body = {'type': 'task-sent'}
        r.event_from_message(
            body, localize=False, adjust_timestamp=Mock(),
        )
        assert body['clock'] == r.clock.value + CLIENT_CLOCK_SKEW

    def test_receive_deduplicates_replayed_event_ids(self):
        r = self.app.events.Receiver(Mock(name='connection'))
        got = []
        r.handlers['*'] = got.append
        event = {'type': 'task-started', 'uuid': 't1',
                 'event_id': 'evt-1', 'clock': 1}
        r.event_from_message = lambda body, **kw: (body['type'], body)
        r._receive([event, dict(event, clock=2)], Mock())
        # The replay after a reconnect carried the same event id: only the
        # first delivery reaches the handler.
        assert len(got) == 1
        assert r.seen_events() == ['evt-1']

    def test_seen_event_ids_are_bounded(self):
        r = self.app.events.Receiver(Mock(name='connection'),
                                     seen_event_ids_limit=2)
        r.handlers['*'] = lambda event: None
        r.event_from_message = lambda body, **kw: (body['type'], body)
        for index in range(3):
            r._receive([{'type': 'task-started', 'event_id': f'e{index}'}],
                       Mock())
        assert r.seen_events() == ['e1', 'e2']

    def test_receive_multi(self):
        r = self.app.events.Receiver(Mock(name='connection'))
        r.process = Mock(name='process')
        efm = r.event_from_message = Mock(name='event_from_message')

        def on_efm(*args):
            return args
        efm.side_effect = on_efm
        r._receive([1, 2, 3], Mock())
        r.process.assert_has_calls([call(1), call(2), call(3)])

    def test_itercapture_limit(self):
        connection = self.app.connection_for_write()
        channel = connection.channel()
        try:
            events_received = [0]

            def handler(event):
                events_received[0] += 1

            producer = self.app.events.Dispatcher(
                connection, enabled=True, channel=channel,
            )
            r = self.app.events.Receiver(
                connection,
                handlers={'*': handler},
                node_id='celery.tests',
            )
            evs = ['ev1', 'ev2', 'ev3', 'ev4', 'ev5']
            for ev in evs:
                producer.send(ev)
            it = r.itercapture(limit=4, wakeup=True)
            next(it)  # skip consumer (see itercapture)
            list(it)
            assert events_received[0] == 4
        finally:
            channel.close()
            connection.close()

    def test_event_queue_exclusive(self):
        self.app.conf.update(
            event_queue_exclusive=True,
            event_queue_durable=False
        )

        ev_recv = self.app.events.Receiver(Mock(name='connection'))
        q = ev_recv.queue

        assert q.exclusive is True
        assert q.durable is False
        assert q.auto_delete is True

    def test_event_queue_durable_and_validation(self):
        self.app.conf.update(
            event_queue_exclusive=False,
            event_queue_durable=True
        )
        ev_recv = self.app.events.Receiver(Mock(name='connection'))
        q = ev_recv.queue

        assert q.durable is True
        assert q.exclusive is False
        assert q.auto_delete is False

        self.app.conf.update(
            event_queue_exclusive=True,
            event_queue_durable=True
        )

        with pytest.raises(ImproperlyConfigured):
            self.app.events.Receiver(Mock(name='connection'))


def test_State(app):
    state = app.events.State()
    assert dict(state.workers) == {}


def test_default_dispatcher(app):
    with app.events.default_dispatcher() as d:
        assert d
        assert d.connection


class DummyConn:
    class transport:
        driver_type = 'amqp'


def test_get_exchange_default_type():
    from celery.events import event
    conn = DummyConn()
    ex = event.get_exchange(conn)
    assert ex.type == 'topic'
    assert ex.name == event.EVENT_EXCHANGE_NAME


def test_get_exchange_redis_type():
    from celery.events import event

    class RedisConn:
        class transport:
            driver_type = 'redis'

    conn = RedisConn()
    ex = event.get_exchange(conn)
    assert ex.type == 'fanout'
    assert ex.name == event.EVENT_EXCHANGE_NAME


def test_get_exchange_custom_name():
    from celery.events import event
    conn = DummyConn()
    ex = event.get_exchange(conn, name='custom')
    assert ex.name == 'custom'


def test_group_from():
    from celery.events import event
    print("event.py loaded from:", event.__file__)
    assert event.group_from('task-sent') == 'task'
    assert event.group_from('custom-my-event') == 'custom'
    assert event.group_from('foo') == 'foo'


class test_EventDispatcherPauseReplay:

    def _dispatcher(self, **kwargs):
        connection = Mock()
        connection.transport.driver_type = 'amqp'
        eventer = EventDispatcher(connection, enabled=False, app=self.app)
        eventer.producer = MockProducer()
        eventer.enabled = True
        for key, value in kwargs.items():
            setattr(eventer, key, value)
        return eventer

    def test_pause_withholds_task_events_but_not_heartbeats(self):
        eventer = self._dispatcher()
        eventer.pause()
        eventer.send('task-received', uuid='t1')
        assert not eventer.producer.has_event('task-received')
        eventer.send('worker-heartbeat')
        assert eventer.producer.has_event('worker-heartbeat')
        assert eventer.stats['dropped_while_paused'] == 1

    def test_resume_replays_events_buffered_before_pause(self):
        eventer = self._dispatcher(buffer_group={'task'})
        eventer.send('task-received', uuid='before')
        eventer.pause()
        eventer.send('task-received', uuid='during')
        eventer.resume()
        sent = [event['uuid'] for batch in eventer.producer.sent
                for event in batch]
        assert sent == ['before']
        assert eventer.stats['dropped_while_paused'] == 1
        assert not eventer.replay_status()['pending']

    def test_pause_keeps_events_buffered_while_offline(self):
        eventer = self._dispatcher()
        eventer.producer.raise_on_publish = True
        eventer.send('task-received', uuid='offline')
        assert eventer._outbound_buffer
        eventer.pause()
        eventer.resume()
        eventer.producer.raise_on_publish = False
        eventer.flush()
        assert [event['uuid'] for event in eventer.producer.sent] == ['offline']
        # Buffered by an outage: its replay is tagged for reconciliation.
        assert eventer.producer.sent[0]['replayed'] is True
        assert eventer.stats['replayed'] == 1

    def test_resume_replays_in_bounded_batches(self):
        eventer = self._dispatcher(replay_batch_size=2)
        eventer.producer.raise_on_publish = True
        for uuid in range(5):
            eventer.send('task-sent', uuid=uuid)
        assert len(eventer._outbound_buffer) == 5

        eventer.producer.raise_on_publish = False
        eventer.flush()
        assert len(eventer.producer.sent) == 2
        assert len(eventer._outbound_buffer) == 3

        eventer.flush()
        assert len(eventer.producer.sent) == 4
        eventer.flush()
        assert not eventer._outbound_buffer
        assert [event['uuid'] for event in eventer.producer.sent] == list(range(5))

    def test_flush_schedules_remaining_replay_with_timer(self):
        timer = Mock()
        timer.call_after.return_value = Mock()
        eventer = self._dispatcher(replay_batch_size=1, timer=timer)
        eventer.producer.raise_on_publish = True
        eventer.send('task-sent', uuid='a')
        eventer.send('task-sent', uuid='b')
        eventer.producer.raise_on_publish = False
        eventer.flush()
        timer.call_after.assert_called_once()
        assert eventer._replay_scheduled
        # the scheduled callback publishes the next batch
        eventer._replay()
        assert [event['uuid'] for event in eventer.producer.sent] == ['a', 'b']
        assert not eventer._outbound_buffer

    def test_replay_marks_events_for_reconciliation(self):
        eventer = self._dispatcher()
        eventer.producer.raise_on_publish = True
        eventer.send('task-started', uuid='task-1')
        status = eventer.replay_status()
        assert status['pending']
        record = status['pending'][0]
        assert record['uuid'] == 'task-1'
        assert record['event_id']
        assert status['stats']['buffered'] == 1

        eventer.producer.raise_on_publish = False
        eventer.flush()
        event = eventer.producer.sent[0]
        assert event['replayed'] is True
        assert event['event_id'] == record['event_id']
        assert not eventer.replay_status()['pending']

    def test_group_batch_replay_is_tagged_only_when_deferred(self):
        eventer = self._dispatcher(buffer_group={'task'})
        eventer.send('task-received', uuid='live')
        eventer.flush()
        assert 'replayed' not in eventer.producer.sent[0][0]
        assert eventer.stats['replayed'] == 0

        eventer.producer.raise_on_publish = True
        eventer.send('task-received', uuid='offline')
        eventer.pause()
        eventer.resume()
        eventer.producer.raise_on_publish = False
        eventer.flush()
        assert eventer.producer.sent[-1][0]['replayed'] is True

    def test_pause_and_resume_are_idempotent(self):
        eventer = self._dispatcher()
        eventer.pause()
        eventer.pause()
        assert eventer.is_paused('task')
        eventer.resume()
        assert not eventer.paused
        eventer.resume()
        assert not eventer.paused

    def test_events_carry_stable_event_id(self):
        event = Event('task-sent', uuid='t1')
        assert event['event_id']
        same = {'event_id': event['event_id'], 'uuid': 't1'}
        rebuilt = Event('task-sent', same)
        assert rebuilt['event_id'] == event['event_id']

    def test_extend_buffer_carries_group_events_and_ids(self):
        first = self._dispatcher(buffer_group={'task'})
        second = self._dispatcher(buffer_group={'task'})
        first.send('task-received', uuid='buffered-before-reconnect')
        event_id = first._group_buffer['task'][0]['event_id']
        first._outbound_buffer.append(('legacy-event', 'task.received'))

        second.extend_buffer(first)
        assert second._group_buffer['task'][0]['uuid'] == \
            'buffered-before-reconnect'
        assert event_id in second._pending_replay
        assert second._pending_replay[event_id]['deferred'] is True

    def test_close_cancels_pending_replay_timer(self):
        timer = Mock()
        entry = timer.call_after.return_value = Mock()
        eventer = self._dispatcher(replay_batch_size=1, timer=timer)
        eventer.producer.raise_on_publish = True
        eventer.send('task-sent', uuid='a')
        eventer.send('task-sent', uuid='b')
        eventer.flush()
        eventer.close()
        timer.cancel.assert_called_with(entry)


def test_single_event_with_seen_id_is_skipped(app):
    receiver = app.events.Receiver(Mock(name='connection'))
    seen = []
    receiver.handlers['*'] = seen.append
    event = {'type': 'worker-heartbeat', 'event_id': 'heartbeat-1'}
    receiver._receive(event, Mock())
    receiver._receive(dict(event), Mock())
    assert len(seen) == 1
