/**
 * Copyright (c) 2016-present, Gregory Szorc
 * All rights reserved.
 *
 * This software may be modified and distributed under the terms
 * of the BSD license. See the LICENSE file for details.
 */

#include "python-zstandard.h"

#define min(a, b) (((a) < (b)) ? (a) : (b))

extern PyObject *ZstdError;

static void ZstdDecompressorIterator_dealloc(ZstdDecompressorIterator *self) {
    Py_XDECREF(self->decompressor);
    Py_XDECREF(self->reader);

    if (self->buffer.buf) {
        PyBuffer_Release(&self->buffer);
        memset(&self->buffer, 0, sizeof(self->buffer));
    }

    if (self->input.src) {
        PyMem_Free((void *)self->input.src);
        self->input.src = NULL;
    }

    PyObject_Del(self);
}

static PyObject *ZstdDecompressorIterator_iter(PyObject *self) {
    Py_INCREF(self);
    return self;
}

static DecompressorIteratorResult
read_decompressor_iterator(ZstdDecompressorIterator *self) {
    size_t zresult;
    PyObject *chunk;
    DecompressorIteratorResult result;
    size_t oldInputPos = self->input.pos;

    result.chunk = NULL;

    chunk = PyBytes_FromStringAndSize(NULL, self->outSize);
    if (!chunk) {
        result.errored = 1;
        return result;
    }

    self->output.dst = PyBytes_AsString(chunk);
    self->output.size = self->outSize;
    self->output.pos = 0;

    Py_BEGIN_ALLOW_THREADS zresult = ZSTD_decompressStream(
        self->decompressor->dctx, &self->output, &self->input);
    Py_END_ALLOW_THREADS

        /* We're done with the pointer. Nullify to prevent anyone from getting a
        handle on a Python object. */
        self->output.dst = NULL;

    if (ZSTD_isError(zresult)) {
        Py_DECREF(chunk);
        PyErr_Format(ZstdError, "zstd decompress error: %s",
                     ZSTD_getErrorName(zresult));
        result.errored = 1;
        return result;
    }

    self->readCount += self->input.pos - oldInputPos;

    /* zresult == 0 only marks the end of a single frame. The stream may still
     * hold another content frame or a skippable frame, so do not treat it as
     * end-of-stream here. End-of-stream is decided in iternext() once the
     * underlying source is actually exhausted and no skippable frame is
     * pending. */

    /* If it produced output data, return it. */
    if (self->output.pos) {
        if (self->output.pos < self->outSize) {
            if (safe_pybytes_resize(&chunk, self->output.pos)) {
                Py_XDECREF(chunk);
                result.errored = 1;
                return result;
            }
        }
    }
    else {
        Py_DECREF(chunk);
        chunk = NULL;
    }

    result.errored = 0;
    result.chunk = chunk;

    return result;
}

/*
 * Raises a ZstdError when the decompression context is parked inside a
 * skippable frame at end-of-input. Returns 1 when an error was raised, 0 when
 * the context is in a clean state.
 *
 * zstd leaves the context on a skippable stage when the source runs dry before
 * the frame's header or declared payload is complete, so this reliably turns a
 * truncated metadata frame into an error instead of a silent clean EOF.
 */
static int raise_if_skippable_truncated(ZstdDecompressorIterator *self) {
    if (!zstd_dctx_inside_skippable_frame(self->decompressor->dctx)) {
        return 0;
    }

    PyErr_SetString(
        ZstdError,
        "truncated skippable frame at end of input: frame header or payload "
        "is incomplete");
    return 1;
}

static PyObject *
ZstdDecompressorIterator_iternext(ZstdDecompressorIterator *self) {
    PyObject *readResult = NULL;
    char *readBuffer;
    Py_ssize_t readSize;
    Py_ssize_t bufferRemaining;
    DecompressorIteratorResult result;

    if (self->finishedOutput) {
        PyErr_SetString(PyExc_StopIteration, "output flushed");
        return NULL;
    }

    /* Drain any input already buffered. zstd itself skips skippable frames, so
     * a metadata-only region simply produces no output on this pass; the loop
     * below keeps reading instead of treating that as end-of-stream. */
    if (self->input.pos < self->input.size) {
        result = read_decompressor_iterator(self);
        if (result.chunk || result.errored) {
            return result.chunk;
        }
    }

read_from_source:

    if (!self->finishedInput) {
        if (self->reader) {
            readResult =
                PyObject_CallMethod(self->reader, "read", "I", self->inSize);
            if (!readResult) {
                return NULL;
            }

            PyBytes_AsStringAndSize(readResult, &readBuffer, &readSize);
        }
        else {
            assert(self->buffer.buf);

            /* Only support contiguous C arrays for now */
            assert(self->buffer.strides == NULL &&
                   self->buffer.suboffsets == NULL);
            assert(self->buffer.itemsize == 1);

            /* TODO avoid memcpy() below */
            readBuffer = (char *)self->buffer.buf + self->bufferOffset;
            bufferRemaining = self->buffer.len - self->bufferOffset;
            readSize = min(bufferRemaining, (Py_ssize_t)self->inSize);
            self->bufferOffset += readSize;
        }

        if (readSize) {
            size_t retained = self->input.size - self->input.pos;
            char *dst;

            if (!self->readCount && self->skipBytes) {
                assert(self->skipBytes < self->inSize);
                if ((Py_ssize_t)self->skipBytes >= readSize) {
                    PyErr_SetString(PyExc_ValueError,
                                    "skip_bytes larger than first input chunk; "
                                    "this scenario is currently unsupported");
                    Py_XDECREF(readResult);
                    return NULL;
                }

                readBuffer = readBuffer + self->skipBytes;
                readSize -= self->skipBytes;
            }

            /* Preserve bytes zstd has not consumed yet. ZSTD_decompressStream()
            deliberately holds back a single "hostage" byte at a frame
            boundary so it can tell where the next frame begins; overwriting it
            would corrupt streams that contain skippable frames or multiple
            content frames. Compact the retained prefix to the front first. */
            if (retained && self->input.pos) {
                memmove((unsigned char *)self->input.src,
                        (unsigned char *)self->input.src + self->input.pos,
                        retained);
            }

            assert(retained <= self->inSize);
            assert(retained + (size_t)readSize <=
                   self->inSize + ZSTD_FRAMEHEADERSIZE_MAX);

            dst = (char *)self->input.src + retained;
            memcpy(dst, readBuffer, readSize);
            self->input.size = retained + (size_t)readSize;
            self->input.pos = 0;
        }
        /* No bytes on first read must mean an empty input stream. */
        else if (!self->readCount) {
            self->finishedInput = 1;
            self->finishedOutput = 1;
            Py_XDECREF(readResult);
            PyErr_SetString(PyExc_StopIteration, "empty input");
            return NULL;
        }
        else {
            self->finishedInput = 1;
        }

        /* We've copied the data managed by memory. Discard the Python object.
         */
        Py_XDECREF(readResult);
    }

    result = read_decompressor_iterator(self);
    if (result.errored || result.chunk) {
        return result.chunk;
    }

    /* No output this round. If the source still has data, the empty result is a
     * legitimate zero-output segment (e.g. a skippable frame) and later frames
     * must still be delivered. */
    if (!self->finishedInput) {
        goto read_from_source;
    }

    /* The source is exhausted. A decompression context parked inside a
     * skippable frame means the metadata frame was cut off rather than the
     * stream ending cleanly. */
    if (raise_if_skippable_truncated(self)) {
        return NULL;
    }

    self->finishedOutput = 1;
    PyErr_SetString(PyExc_StopIteration, "input exhausted");
    return NULL;
}

PyType_Slot ZstdDecompressorIteratorSlots[] = {
    {Py_tp_dealloc, ZstdDecompressorIterator_dealloc},
    {Py_tp_iter, ZstdDecompressorIterator_iter},
    {Py_tp_iternext, ZstdDecompressorIterator_iternext},
    {Py_tp_new, PyType_GenericNew},
    {0, NULL},
};

PyType_Spec ZstdDecompressorIteratorSpec = {
    "zstandard.backend_c.ZstdDecompressorIterator",
    sizeof(ZstdDecompressorIterator),
    0,
    Py_TPFLAGS_DEFAULT | Py_TPFLAGS_BASETYPE,
    ZstdDecompressorIteratorSlots,
};

PyTypeObject *ZstdDecompressorIteratorType;

void decompressoriterator_module_init(PyObject *mod) {
    ZstdDecompressorIteratorType =
        (PyTypeObject *)PyType_FromSpec(&ZstdDecompressorIteratorSpec);
    if (PyType_Ready(ZstdDecompressorIteratorType) < 0) {
        return;
    }
}
