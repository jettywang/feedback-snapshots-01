Fixed ``open_signal_receiver`` on asyncio discarding the host's previous
signal registration when the receiver scope exited or when registration
failed partway through, so later signals were reset to the default
disposition or delivered to the abandoned receiver; the previous
``loop.add_signal_handler`` registration is now restored on cleanup and
rolled back when initialization fails
