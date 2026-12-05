from peewee import HYBRID_JOIN_BINDINGS_ATTR
from peewee import JOIN
from peewee import ModelDescriptor
from peewee import Node


def attach_hybrid_join_bindings(expression, bindings):
    """Tag a hybrid SQL expression with the join bindings it depends on."""
    if not bindings:
        return expression
    if not isinstance(expression, Node):
        raise TypeError('Hybrid SQL expression must be a peewee Node, got '
                        '%r' % type(expression))
    setattr(expression, HYBRID_JOIN_BINDINGS_ATTR, tuple(bindings))
    return expression


class HybridJoinBinding(object):
    """Declares an aliased association required by a hybrid SQL expression.

    The same aliased source handle should be referenced by the SQL expression
    and by the binding, so the expression's columns and the JOIN source use
    the identical alias::

        grant_alias = ReviewGrant.alias('review_grant')

        can_review = hybrid_property(fget).expression(can_review_expr)
        can_review.join(grant_alias,
                        on=(grant_alias.work_order == WorkOrder.id))
        WorkOrder.can_review = can_review

    The join defaults to ``LEFT OUTER`` so that records without an association
    row stay in the list; the hybrid expression itself must normalize SQL
    three-valued ``NULL`` to the same strict boolean the Python getter
    returns.
    """

    def __init__(self, target, on=None, join_type=None, alias=None):
        self.target = target
        self.on = on
        self.join_type = (join_type if join_type is not None
                          else JOIN.LEFT_OUTER)
        self.alias = alias
        self._source = None

    def resolve_source(self):
        """Return the SQL source node used as the join's right-hand side."""
        if self._source is not None:
            return self._source
        target = self.target
        if self.alias is not None and not isinstance(target, Node):
            # A model class plus an explicit alias name: build the stable
            # ModelAlias (callers may reference this same handle from the
            # hybrid expression).
            self._source = target.alias(self.alias)
        else:
            self._source = target
        return self._source


# Hybrid methods/attributes, based on similar functionality in SQLAlchemy:
# http://docs.sqlalchemy.org/en/improve_toc/orm/extensions/hybrid.html
class hybrid_method(ModelDescriptor):
    def __init__(self, func, expr=None, join_bindings=()):
        self.func = func
        self.expr = expr or func
        self._join_bindings = tuple(join_bindings)

    def __get__(self, instance, instance_type):
        if instance is None:
            bound_expr = self.expr.__get__(instance_type,
                                          instance_type.__class__)
            if self._join_bindings:
                bindings = self._join_bindings

                def hybrid_method_expr(*args, **kwargs):
                    return attach_hybrid_join_bindings(
                        bound_expr(*args, **kwargs), bindings)

                return hybrid_method_expr
            return bound_expr
        return self.func.__get__(instance, instance_type)

    def expression(self, expr):
        self.expr = expr
        return self

    def join(self, target, on=None, join_type=JOIN.LEFT_OUTER, alias=None):
        self._join_bindings = self._join_bindings + (
            HybridJoinBinding(target, on=on, join_type=join_type,
                              alias=alias),)
        return self


class hybrid_property(ModelDescriptor):
    def __init__(self, fget, fset=None, fdel=None, expr=None,
                 join_bindings=()):
        self.fget = fget
        self.fset = fset
        self.fdel = fdel
        self.expr = expr or fget
        self._join_bindings = tuple(join_bindings)

    def __get__(self, instance, instance_type):
        if instance is None:
            expression = self.expr(instance_type)
            return attach_hybrid_join_bindings(expression,
                                               self._join_bindings)
        return self.fget(instance)

    def __set__(self, instance, value):
        if self.fset is None:
            raise AttributeError('Cannot set attribute.')
        self.fset(instance, value)

    def __delete__(self, instance):
        if self.fdel is None:
            raise AttributeError('Cannot delete attribute.')
        self.fdel(instance)

    def setter(self, fset):
        self.fset = fset
        return self

    def deleter(self, fdel):
        self.fdel = fdel
        return self

    def expression(self, expr):
        self.expr = expr
        return self

    def join(self, target, on=None, join_type=JOIN.LEFT_OUTER, alias=None):
        """Declare the aliased association backing this hybrid's SQL expression.

        The binding is applied automatically to every
        :class:`peewee.ModelSelect` that references this hybrid in its
        WHERE / SELECT / ORDER BY / HAVING clauses.  Use
        :meth:`peewee.ModelSelect.with_hybrid_joins` to apply the declared
        joins explicitly (for example when projecting the alias columns).
        """
        self._join_bindings = self._join_bindings + (
            HybridJoinBinding(target, on=on, join_type=join_type,
                              alias=alias),)
        return self
