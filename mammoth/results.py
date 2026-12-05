import collections

from .lists import unique


class Result(object):
    def __init__(self, value, messages, audit=None):
        self.value = value
        self.messages = unique(messages)
        self.audit = audit
    
    def map(self, func):
        return Result(func(self.value), self.messages, self.audit)
    
    def bind(self, func):
        result = func(self.value)
        return Result(result.value, self.messages + result.messages, result.audit)


Message = collections.namedtuple("Message", ["type", "message"])


def warning(message):
    return Message("warning", message)


def success(value):
    return Result(value, [])


def combine(results):
    values = []
    messages = []
    audit = None
    for result in results:
        values.append(result.value)
        for message in result.messages:
            messages.append(message)
        if audit is None:
            audit = result.audit
        
    return Result(values, messages, audit)


def map(func, *args):
    return combine(args).map(lambda values: func(*values))
