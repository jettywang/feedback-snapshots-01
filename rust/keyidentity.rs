//! Wire-format identity of CBOR map keys.
//!
//! Python's mapping semantics identify keys by ``__eq__``/``__hash__``, which
//! conflates distinct CBOR data items from different major types (for example
//! the unsigned integer ``1``, the float ``1.0``, the boolean ``true`` and the
//! simple value ``5`` all compare equal to a Python integer).  The decoder
//! therefore tracks a separate, recursive *wire identity* for every key that
//! participates in a Python-level collision so that callers can tell:
//!
//! * a genuine repeated wire key (the same CBOR data item twice);
//! * a legal wire map whose keys are distinct on the wire but cannot be
//!   represented losslessly in a plain ``dict``;
//! * ordinary heterogeneous keys that Python already keeps apart
//!   (e.g. ``1``, ``"1"`` and ``b"1"``).
//!
//! The classification is lazy: a wire identity is only computed for the two
//! keys involved in a Python collision, so the common decoding path keeps the
//! same per-key cost and allocates no per-map side table.

use crate::types::{CBORDecodeError, CBORSimpleValue, CBORTag};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList, PySet, PyTuple};
use pyo3::{create_exception, pyclass, pymethods, Bound, Py, PyAny, PyResult, Python};
use std::collections::{HashMap, HashSet};

create_exception!(
    cbor2,
    CBORMapKeyError,
    CBORDecodeError,
    "Base class for CBOR map key conflicts: repeated wire keys or wire-distinct keys that \
     collide under Python equality."
);
create_exception!(
    cbor2,
    CBORDuplicateKeyError,
    CBORMapKeyError,
    "Raised in strict key mode (allow_duplicate_keys=False) when the same CBOR wire key \
     appears more than once in the same map."
);
create_exception!(
    cbor2,
    CBORKeyCollisionError,
    CBORMapKeyError,
    "Raised in strict key mode when distinct CBOR wire keys compare equal in Python and the \
     mapping therefore cannot be represented losslessly as a dict. Decode with \
     key_mode=\"wire\" to preserve every entry."
);

/// Selects the container used for decoded maps.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum KeyMode {
    /// Plain `dict` (mutable) or `frozendict` (immutable), matching the
    /// historical behaviour. Python equality/hash decides key identity.
    Dict,
    /// [`CBORMap`], an ordered sequence of all `(key, value)` pairs that keeps
    /// wire-distinct and even repeated keys.
    Wire,
}

impl KeyMode {
    pub fn parse(value: &str) -> PyResult<Self> {
        match value {
            "dict" | "default" | "legacy" => Ok(KeyMode::Dict),
            "wire" | "preserve" | "pairs" => Ok(KeyMode::Wire),
            other => Err(PyValueError::new_err(format!(
                "invalid key_mode {other:?}: expected 'dict' (default) or 'wire'"
            ))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            KeyMode::Dict => "dict",
            KeyMode::Wire => "wire",
        }
    }
}

/// A structural identity of a decoded key at the CBOR wire data-model level.
///
/// Unlike Python equality, different CBOR major types always get different
/// variants.  The payloads are only materialised on the anomalous collision
/// path, so they stay small and transient.
#[derive(Clone, PartialEq, Eq, Hash)]
pub enum WireKey {
    /// Exact decimal value of a Python integer (unsigned, negative or bignum).
    Int(String),
    Text(String),
    Bytes(Vec<u8>),
    Bool(bool),
    Null,
    Simple(u8),
    /// IEEE-754 bits of the decoded float (f16/f32 are promoted to f64).
    FloatBits(u64),
    Array(Vec<WireKey>),
    Map(Vec<(WireKey, WireKey)>),
    Tag(u64, Box<WireKey>),
    /// Fallback for hook-produced or otherwise exotic key objects.
    Other(String),
}

const MAX_IDENTITY_DEPTH: u8 = 12;

/// Compute the wire identity of a decoded key object.
pub fn wire_identity<'py>(
    py: Python<'py>,
    key: &Bound<'py, PyAny>,
    depth: u8,
) -> PyResult<WireKey> {
    if depth > MAX_IDENTITY_DEPTH {
        return Ok(WireKey::Other(format!(
            "<deep {}>",
            key.get_type().qualname()?
        )));
    }

    if key.is_instance_of::<pyo3::types::PyBool>() {
        return Ok(WireKey::Bool(key.extract::<bool>()?));
    }
    if key.is_none() {
        return Ok(WireKey::Null);
    }
    if let Ok(simple) = key.cast::<CBORSimpleValue>() {
        return Ok(WireKey::Simple(simple.borrow().0));
    }
    if let Ok(tag) = key.cast::<CBORTag>() {
        let borrowed = tag.borrow();
        let tag_number = borrowed.tag;
        let inner = wire_identity(py, &borrowed.value.bind(py), depth + 1)?;
        return Ok(WireKey::Tag(tag_number, Box::new(inner)));
    }
    if key.cast::<pyo3::types::PyInt>().is_ok() {
        // The decimal representation is exact for arbitrary-precision ints
        // (unsigned, negative and tag-2/3 bignums alike).
        return Ok(WireKey::Int(key.repr()?.to_str()?.to_owned()));
    }
    if let Ok(float) = key.cast::<pyo3::types::PyFloat>() {
        return Ok(WireKey::FloatBits(float.extract::<f64>()?.to_bits()));
    }
    if let Ok(text) = key.cast::<pyo3::types::PyString>() {
        return Ok(WireKey::Text(text.to_str()?.to_owned()));
    }
    if let Ok(bytes) = key.cast::<pyo3::types::PyBytes>() {
        return Ok(WireKey::Bytes(bytes.as_bytes().to_vec()));
    }
    if let Ok(array) = key.cast::<PyTuple>() {
        let mut items = Vec::with_capacity(array.len());
        for item in array.iter() {
            items.push(wire_identity(py, &item, depth + 1)?);
        }
        return Ok(WireKey::Array(items));
    }
    if let Ok(items) = key.call_method0("items") {
        let mut pairs = Vec::new();
        for item in items.try_iter()? {
            let item = item?;
            let (pair_key, pair_value): (Bound<'py, PyAny>, Bound<'py, PyAny>) =
                item.extract()?;
            pairs.push((
                wire_identity(py, &pair_key, depth + 1)?,
                wire_identity(py, &pair_value, depth + 1)?,
            ));
        }
        return Ok(WireKey::Map(pairs));
    }

    Ok(WireKey::Other(format!(
        "{}:{}",
        key.get_type().qualname()?,
        key.repr()?.to_str()?
    )))
}

/// Human-readable CBOR type name for a wire identity.
pub fn wire_label(identity: &WireKey) -> String {
    match identity {
        WireKey::Int(_) => "integer".to_owned(),
        WireKey::Text(_) => "text string".to_owned(),
        WireKey::Bytes(_) => "byte string".to_owned(),
        WireKey::Bool(_) => "boolean".to_owned(),
        WireKey::Null => "null".to_owned(),
        WireKey::Simple(value) => format!("simple value ({value})"),
        WireKey::FloatBits(_) => "float".to_owned(),
        WireKey::Array(_) => "array".to_owned(),
        WireKey::Map(_) => "map".to_owned(),
        WireKey::Tag(tag, _) => format!("semantic tag {tag}"),
        WireKey::Other(_) => "other".to_owned(),
    }
}

fn attach_conflict_attributes(
    py: Python<'_>,
    error: PyErr,
    reason: &str,
    new_key: &Bound<'_, PyAny>,
    previous_key: Option<&Bound<'_, PyAny>>,
) -> PyResult<PyErr> {
    let exception = error.value(py);
    exception.setattr("reason", reason)?;
    exception.setattr("key", new_key.clone())?;
    if let Some(previous) = previous_key {
        exception.setattr("previous_key", previous.clone())?;
    }
    Ok(error)
}

/// Classify a pair of Python-equal keys as either a true wire duplicate or a
/// legal cross-type collision, and raise the matching stable error.
pub fn raise_key_conflict<'py>(
    py: Python<'py>,
    new_key: &Bound<'py, PyAny>,
    previous_key: &Bound<'py, PyAny>,
) -> PyResult<()> {
    let new_identity = wire_identity(py, new_key, 0)?;
    let previous_identity = wire_identity(py, previous_key, 0)?;

    if new_identity == previous_identity {
        let repr = new_key.repr()?;
        let message = format!("Duplicate map key: {}", repr.to_str()?);
        let error = CBORDuplicateKeyError::new_err(message);
        return Err(attach_conflict_attributes(
            py,
            error,
            "duplicate_wire_key",
            new_key,
            Some(previous_key),
        )?);
    }

    let new_label = wire_label(&new_identity);
    let previous_label = wire_label(&previous_identity);
    let new_repr = new_key.repr()?;
    let previous_repr = previous_key.repr()?;
    let message = format!(
        "Map key {} (CBOR {new_label}) is distinct on the wire from earlier key {} \
         (CBOR {previous_label}), but the two compare equal in Python and cannot be kept as \
         separate keys in a dict; decode with key_mode=\"wire\" to preserve all entries",
        new_repr.to_str()?,
        previous_repr.to_str()?
    );
    let error = CBORKeyCollisionError::new_err(message);
    Err(attach_conflict_attributes(
        py,
        error,
        "python_key_collision",
        new_key,
        Some(previous_key),
    )?)
}

fn duplicate_error<'py>(key: &Bound<'py, PyAny>) -> PyResult<()> {
    let repr = key.repr()?;
    Err(CBORDuplicateKeyError::new_err(format!(
        "Duplicate map key: {}",
        repr.to_str()?
    )))
}

/// Strict-key check for the mutable `dict` decoding path.
///
/// Uses the output dict for the fast Python-equality test (no extra storage);
/// only when a collision is found does it locate the stored key and compare
/// wire identities.
pub fn check_dict_key<'py>(
    py: Python<'py>,
    key: &Bound<'py, PyAny>,
    dict: &Bound<'py, PyDict>,
) -> PyResult<()> {
    if !dict.contains(key)? {
        return Ok(());
    }

    for candidate in dict.as_any().try_iter()? {
        let candidate = candidate?;
        if candidate.eq(key)? {
            return raise_key_conflict(py, key, &candidate);
        }
    }

    duplicate_error(key)
}

/// Strict-key check for the immutable (`Vec<(key, value)>` then
/// `frozendict`) decoding path.
///
/// `seen` is the Python set used for the O(1) Python-equality fast path;
/// the accumulated `items` provide the earlier key object for wire
/// classification on the anomalous path. Raises the stable key-conflict error
/// when a Python-level collision is found; otherwise records the new key.
pub fn check_items_key<'py>(
    py: Python<'py>,
    key: &Bound<'py, PyAny>,
    items: &[(Bound<'py, PyAny>, Bound<'py, PyAny>)],
    seen: &Bound<'py, PySet>,
) -> PyResult<()> {
    if seen.contains(key)? {
        if let Some((previous, _)) = items
            .iter()
            .find(|(candidate, _)| candidate.eq(key).unwrap_or(false))
        {
            raise_key_conflict(py, key, previous)?;
        }
        duplicate_error(key)?;
        return Ok(());
    }

    seen.add(key.clone())?;
    Ok(())
}

/// An ordered, immutable CBOR map that preserves every wire pair, including
/// repeated keys and keys that collapse under Python equality.
///
/// It behaves like a read-only mapping for last-wins lookups and exposes the
/// full pair sequence via [`CBORMap::items`] / [`CBORMap::pairs`] and a
/// three-way classification via [`CBORMap::classify`].
#[pyclass(module = "cbor2", name = "CBORMap", mapping)]
pub struct CBORMap {
    pairs: Vec<(Py<PyAny>, Py<PyAny>)>,
}

impl CBORMap {
    pub fn from_pairs(pairs: Vec<(Py<PyAny>, Py<PyAny>)>) -> Self {
        Self { pairs }
    }
}

#[pymethods]
impl CBORMap {
    #[new]
    #[pyo3(signature = (pairs = None))]
    fn new(pairs: Option<&Bound<'_, PyAny>>) -> PyResult<Self> {
        let Some(iterable) = pairs else {
            return Ok(Self { pairs: Vec::new() });
        };

        let mut collected = Vec::new();
        for item in iterable.try_iter()? {
            let item = item?;
            let tuple = item.cast::<PyTuple>()?;
            if tuple.len() != 2 {
                return Err(PyValueError::new_err(
                    "CBORMap pairs must be (key, value) 2-tuples",
                ));
            }
            collected.push((
                tuple.get_item(0)?.unbind(),
                tuple.get_item(1)?.unbind(),
            ));
        }
        Ok(Self { pairs: collected })
    }

    fn __len__(&self) -> usize {
        self.pairs.len()
    }

    fn __iter__<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, pyo3::types::PyIterator>> {
        let keys = PyList::new(py, self.pairs.iter().map(|(key, _)| key.bind(py)))?;
        keys.try_iter()
    }

    fn __getitem__<'py>(
        &self,
        py: Python<'py>,
        key: &Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, PyAny>> {
        for (candidate, value) in self.pairs.iter().rev() {
            if candidate.bind(py).eq(key)? {
                return Ok(value.bind(py).clone());
            }
        }
        Err(pyo3::exceptions::PyKeyError::new_err(key.repr()?.to_string()))
    }

    #[pyo3(signature = (key, default = None))]
    fn get<'py>(
        &self,
        py: Python<'py>,
        key: &Bound<'py, PyAny>,
        default: Option<&Bound<'py, PyAny>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        match self.__getitem__(py, key) {
            Ok(value) => Ok(value),
            Err(error) if error.is_instance_of::<pyo3::exceptions::PyKeyError>(py) => {
                Ok(default.map_or_else(|| py.None().into_bound(py), |value| value.clone()))
            }
            Err(error) => Err(error),
        }
    }

    fn __contains__<'py>(&self, py: Python<'py>, key: &Bound<'py, PyAny>) -> PyResult<bool> {
        Ok(self
            .pairs
            .iter()
            .any(|(candidate, _)| candidate.bind(py).eq(key).unwrap_or(false)))
    }

    /// All `(key, value)` pairs in wire order, with every entry preserved.
    fn items<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyList>> {
        let mut tuples = Vec::with_capacity(self.pairs.len());
        for (key, value) in &self.pairs {
            tuples.push(PyTuple::new(py, [key.bind(py), value.bind(py)])?);
        }
        Ok(PyList::new(py, tuples)?)
    }

    /// All keys in wire order, including repeats and Python-colliding keys.
    fn keys<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyList>> {
        Ok(PyList::new(
            py,
            self.pairs.iter().map(|(key, _)| key.bind(py)),
        )?)
    }

    /// All values in wire order.
    fn values<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyList>> {
        Ok(PyList::new(
            py,
            self.pairs.iter().map(|(_, value)| value.bind(py)),
        )?)
    }

    #[getter]
    fn pairs<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyList>> {
        self.items(py)
    }

    fn __repr__<'py>(&self, py: Python<'py>) -> PyResult<String> {
        Ok(format!("CBORMap({})", self.items(py)?.repr()?))
    }

    /// Classify the preserved pairs into true wire-duplicate groups and
    /// Python-equality collision groups.
    ///
    /// Returns a dict with ``pair_count``, ``duplicate_groups`` and
    /// ``collision_groups``.  Each group is a dict with ``kind``,
    /// ``positions`` (0-based pair indices), ``keys`` and (for collisions)
    /// ``wire_types``.
    fn classify<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let identities: Vec<WireKey> = self
            .pairs
            .iter()
            .map(|(key, _)| wire_identity(py, key.bind(py), 0))
            .collect::<PyResult<_>>()?;
        let pair_count = self.pairs.len();

        let mut wire_groups: HashMap<WireKey, Vec<usize>> = HashMap::new();
        for (position, identity) in identities.iter().enumerate() {
            wire_groups
                .entry(identity.clone())
                .or_default()
                .push(position);
        }

        let duplicate_groups = PyList::empty(py);
        for (identity, positions) in &wire_groups {
            if positions.len() < 2 {
                continue;
            }
            let group = PyDict::new(py);
            group.set_item("kind", "duplicate_wire_key")?;
            group.set_item("wire_type", wire_label(identity))?;
            group.set_item("positions", PyList::new(py, positions.iter().copied())?)?;
            group.set_item(
                "keys",
                PyList::new(py, positions.iter().map(|&i| self.pairs[i].0.bind(py)))?,
            )?;
            duplicate_groups.append(group)?;
        }

        // Group positions by Python equality (O(n^2) comparisons; this is an
        // opt-in analysis call, not part of decoding).
        let mut python_groups: Vec<Vec<usize>> = Vec::new();
        for position in 0..pair_count {
            let key = self.pairs[position].0.bind(py);
            let mut placed = false;
            for group in &mut python_groups {
                let representative = self.pairs[group[0]].0.bind(py);
                if representative.eq(&key)? {
                    group.push(position);
                    placed = true;
                    break;
                }
            }
            if !placed {
                python_groups.push(vec![position]);
            }
        }

        let collision_groups = PyList::empty(py);
        for group in &python_groups {
            if group.len() < 2 {
                continue;
            }
            let distinct_wire: HashSet<&WireKey> =
                group.iter().map(|&i| &identities[i]).collect();
            if distinct_wire.len() < 2 {
                continue;
            }

            let report_group = PyDict::new(py);
            report_group.set_item("kind", "python_key_collision")?;
            report_group.set_item("positions", PyList::new(py, group.iter().copied())?)?;
            report_group.set_item(
                "keys",
                PyList::new(py, group.iter().map(|&i| self.pairs[i].0.bind(py)))?,
            )?;
            report_group.set_item(
                "wire_types",
                PyList::new(py, group.iter().map(|&i| wire_label(&identities[i])))?,
            )?;
            collision_groups.append(report_group)?;
        }

        let report = PyDict::new(py);
        report.set_item("pair_count", pair_count)?;
        report.set_item("duplicate_groups", duplicate_groups)?;
        report.set_item("collision_groups", collision_groups)?;
        Ok(report)
    }
}
