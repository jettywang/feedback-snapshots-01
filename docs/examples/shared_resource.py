from nameko.extensions import DependencyProvider
from nameko.reconfiguration import SharedResource


class DeviceSocket(object):
    def __init__(self, settings):
        self.settings = settings

    def read(self):
        return "data from {}".format(self.settings)

    def close(self):
        pass


class DeviceConnection(SharedResource):
    """ A shared, reconfigurable connection to a small device. """

    def build_resource(self, settings):
        # open and validate a candidate using the new settings; raise if the
        # candidate is invalid, in which case the active resource is kept
        return DeviceSocket(settings)

    def close_resource(self, resource):
        resource.close()


class Device(DependencyProvider):
    connection = DeviceConnection()

    def reload(self, settings):
        # the single shared connection switches once; workers already running
        # keep using the previous generation until they finish
        self.connection.reconfigure(settings)

    def get_dependency(self, worker_ctx):
        # each worker gets a context manager that leases the active resource
        return self.connection.lease


class Service:
    name = "service"
    device_a = Device()
    device_b = Device()

    def read_device(self):
        with self.device_a() as connection:
            return connection.read()
