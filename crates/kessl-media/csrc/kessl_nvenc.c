/*
 * Thin C layer over NVIDIA's NVENC API (nvEncodeAPI64.dll, installed with the NVIDIA driver).
 * The struct layouts come from NVIDIA's header (nvEncodeAPI.h, MIT, via FFmpeg's
 * nv-codec-headers n11.1.5.3); Rust only sees the small API below (kessl-media/src/nvenc.rs).
 *
 * Synchronous low-latency encoding of D3D11 NV12 textures: P1 preset, ultra-low-latency
 * tuning, CBR with a one-frame VBV, no B-frames, infinite GOP (keyframes on demand), SPS/PPS
 * repeated with every IDR.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "nvEncodeAPI.h"

typedef NVENCSTATUS(NVENCAPI *PfnCreateInstance)(NV_ENCODE_API_FUNCTION_LIST *);
typedef NVENCSTATUS(NVENCAPI *PfnGetMaxSupportedVersion)(uint32_t *);
typedef void (*KesslSink)(void *user, const uint8_t *data, uint32_t len, int keyframe);

typedef struct KesslNvenc {
    NV_ENCODE_API_FUNCTION_LIST api;
    void *encoder;
    NV_ENC_INITIALIZE_PARAMS init;
    NV_ENC_CONFIG config;
    NV_ENC_OUTPUT_PTR bitstream;
    uint32_t width, height, fps;
} KesslNvenc;

static INIT_ONCE g_once = INIT_ONCE_STATIC_INIT;
static PfnCreateInstance g_create;
static uint32_t g_driver_version; /* (major << 4) | minor */
static int g_load_error;          /* 1: no DLL, 2: missing entry points */

static const char *status_name(NVENCSTATUS s) {
    switch (s) {
    case NV_ENC_SUCCESS: return "success";
    case NV_ENC_ERR_NO_ENCODE_DEVICE: return "no encode device";
    case NV_ENC_ERR_UNSUPPORTED_DEVICE: return "unsupported device";
    case NV_ENC_ERR_INVALID_ENCODERDEVICE: return "invalid encoder device";
    case NV_ENC_ERR_INVALID_DEVICE: return "invalid device";
    case NV_ENC_ERR_DEVICE_NOT_EXIST: return "device does not exist";
    case NV_ENC_ERR_INVALID_PTR: return "invalid pointer";
    case NV_ENC_ERR_INVALID_EVENT: return "invalid event";
    case NV_ENC_ERR_INVALID_PARAM: return "invalid parameter";
    case NV_ENC_ERR_INVALID_CALL: return "invalid call";
    case NV_ENC_ERR_OUT_OF_MEMORY: return "out of memory (or too many encoding sessions)";
    case NV_ENC_ERR_ENCODER_NOT_INITIALIZED: return "encoder not initialized";
    case NV_ENC_ERR_UNSUPPORTED_PARAM: return "unsupported parameter";
    case NV_ENC_ERR_LOCK_BUSY: return "lock busy";
    case NV_ENC_ERR_NOT_ENOUGH_BUFFER: return "not enough buffer";
    case NV_ENC_ERR_INVALID_VERSION: return "invalid API version (driver too old)";
    case NV_ENC_ERR_MAP_FAILED: return "map failed";
    case NV_ENC_ERR_NEED_MORE_INPUT: return "need more input";
    case NV_ENC_ERR_ENCODER_BUSY: return "encoder busy";
    case NV_ENC_ERR_EVENT_NOT_REGISTERD: return "event not registered";
    case NV_ENC_ERR_GENERIC: return "generic error";
    case NV_ENC_ERR_INCOMPATIBLE_CLIENT_KEY: return "incompatible client key";
    case NV_ENC_ERR_UNIMPLEMENTED: return "not implemented";
    case NV_ENC_ERR_RESOURCE_REGISTER_FAILED: return "resource register failed";
    case NV_ENC_ERR_RESOURCE_NOT_REGISTERED: return "resource not registered";
    case NV_ENC_ERR_RESOURCE_NOT_MAPPED: return "resource not mapped";
    default: return "unknown error";
    }
}

static int fail(KesslNvenc *e, const char *what, NVENCSTATUS s, char *err, int errlen) {
    const char *detail = NULL;
    if (e && e->encoder && e->api.nvEncGetLastErrorString)
        detail = e->api.nvEncGetLastErrorString(e->encoder);
    _snprintf_s(err, errlen, _TRUNCATE, "%s: %s (%d)%s%s", what, status_name(s), (int)s,
                detail && *detail ? ": " : "", detail && *detail ? detail : "");
    return 0;
}

static BOOL CALLBACK load_once(PINIT_ONCE once, PVOID param, PVOID *ctx) {
    (void)once; (void)param; (void)ctx;
    HMODULE lib = LoadLibraryExW(L"nvEncodeAPI64.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!lib) {
        g_load_error = 1;
        return TRUE;
    }
    PfnGetMaxSupportedVersion max_version =
        (PfnGetMaxSupportedVersion)(void *)GetProcAddress(lib, "NvEncodeAPIGetMaxSupportedVersion");
    PfnCreateInstance create = (PfnCreateInstance)(void *)GetProcAddress(lib, "NvEncodeAPICreateInstance");
    if (!max_version || !create) {
        g_load_error = 2;
        return TRUE;
    }
    max_version(&g_driver_version);
    g_create = create;
    return TRUE;
}

/* Loads the driver's NVENC library. Returns 1 if usable. */
int kessl_nvenc_available(char *err, int errlen) {
    InitOnceExecuteOnce(&g_once, load_once, NULL, NULL);
    if (g_load_error == 1) {
        _snprintf_s(err, errlen, _TRUNCATE, "nvEncodeAPI64.dll not found (NVIDIA driver not installed)");
        return 0;
    }
    if (g_load_error == 2) {
        _snprintf_s(err, errlen, _TRUNCATE, "nvEncodeAPI64.dll has no NVENC entry points");
        return 0;
    }
    uint32_t need = (NVENCAPI_MAJOR_VERSION << 4) | NVENCAPI_MINOR_VERSION;
    if (g_driver_version < need) {
        _snprintf_s(err, errlen, _TRUNCATE,
                    "the NVIDIA driver supports NVENC API %u.%u, kessl needs %u.%u: update the driver",
                    g_driver_version >> 4, g_driver_version & 0xf, NVENCAPI_MAJOR_VERSION, NVENCAPI_MINOR_VERSION);
        return 0;
    }
    return 1;
}

static void apply_bitrate(KesslNvenc *e, uint32_t bitrate) {
    NV_ENC_RC_PARAMS *rc = &e->config.rcParams;
    rc->rateControlMode = NV_ENC_PARAMS_RC_CBR;
    rc->averageBitRate = bitrate;
    rc->maxBitRate = bitrate;
    /* One frame of VBV: every frame fits its time slot, so no frame waits behind a big one. */
    rc->vbvBufferSize = bitrate / (e->fps ? e->fps : 60);
    rc->vbvInitialDelay = rc->vbvBufferSize;
}

void kessl_nvenc_close(KesslNvenc *e) {
    if (!e)
        return;
    if (e->encoder) {
        if (e->bitstream)
            e->api.nvEncDestroyBitstreamBuffer(e->encoder, e->bitstream);
        e->api.nvEncDestroyEncoder(e->encoder);
    }
    free(e);
}

/* Opens an encoding session on an ID3D11Device. Returns 1 on success. */
int kessl_nvenc_open(void *d3d11_device, int hevc, uint32_t width, uint32_t height, uint32_t fps,
                  uint32_t bitrate, KesslNvenc **out, char *err, int errlen) {
    *out = NULL;
    if (!kessl_nvenc_available(err, errlen))
        return 0;
    KesslNvenc *e = (KesslNvenc *)calloc(1, sizeof *e);
    if (!e) {
        _snprintf_s(err, errlen, _TRUNCATE, "out of memory");
        return 0;
    }
    e->width = width;
    e->height = height;
    e->fps = fps ? fps : 60;

    e->api.version = NV_ENCODE_API_FUNCTION_LIST_VER;
    NVENCSTATUS s = g_create(&e->api);
    if (s != NV_ENC_SUCCESS) {
        fail(NULL, "NvEncodeAPICreateInstance", s, err, errlen);
        kessl_nvenc_close(e);
        return 0;
    }

    NV_ENC_OPEN_ENCODE_SESSION_EX_PARAMS open;
    memset(&open, 0, sizeof open);
    open.version = NV_ENC_OPEN_ENCODE_SESSION_EX_PARAMS_VER;
    open.deviceType = NV_ENC_DEVICE_TYPE_DIRECTX;
    open.device = d3d11_device;
    open.apiVersion = NVENCAPI_VERSION;
    s = e->api.nvEncOpenEncodeSessionEx(&open, &e->encoder);
    if (s != NV_ENC_SUCCESS) {
        fail(NULL, "open encode session", s, err, errlen);
        kessl_nvenc_close(e);
        return 0;
    }

    GUID codec = hevc ? NV_ENC_CODEC_HEVC_GUID : NV_ENC_CODEC_H264_GUID;
    GUID codecs[32];
    uint32_t available = 0, count = 0;
    int supported = 0;
    s = e->api.nvEncGetEncodeGUIDCount(e->encoder, &available);
    if (s == NV_ENC_SUCCESS && available > 0 && available <= 32)
        s = e->api.nvEncGetEncodeGUIDs(e->encoder, codecs, available, &count);
    if (s == NV_ENC_SUCCESS) {
        for (uint32_t i = 0; i < count && i < 32; i++)
            if (memcmp(&codecs[i], &codec, sizeof codec) == 0)
                supported = 1;
    }
    if (!supported) {
        _snprintf_s(err, errlen, _TRUNCATE, "this GPU cannot encode %s (status %d, %u/%u codecs, first %08lx)",
                    hevc ? "HEVC" : "H.264", (int)s, count, available, count ? codecs[0].Data1 : 0ul);
        kessl_nvenc_close(e);
        return 0;
    }

    NV_ENC_PRESET_CONFIG preset;
    memset(&preset, 0, sizeof preset);
    preset.version = NV_ENC_PRESET_CONFIG_VER;
    preset.presetCfg.version = NV_ENC_CONFIG_VER;
    s = e->api.nvEncGetEncodePresetConfigEx(e->encoder, codec, NV_ENC_PRESET_P1_GUID,
                                            NV_ENC_TUNING_INFO_ULTRA_LOW_LATENCY, &preset);
    if (s != NV_ENC_SUCCESS) {
        fail(e, "get preset config", s, err, errlen);
        kessl_nvenc_close(e);
        return 0;
    }
    e->config = preset.presetCfg;
    e->config.version = NV_ENC_CONFIG_VER;
    e->config.gopLength = NVENC_INFINITE_GOPLENGTH;
    e->config.frameIntervalP = 1;
    apply_bitrate(e, bitrate);
    if (hevc) {
        e->config.profileGUID = NV_ENC_HEVC_PROFILE_MAIN_GUID;
        e->config.encodeCodecConfig.hevcConfig.idrPeriod = NVENC_INFINITE_GOPLENGTH;
        e->config.encodeCodecConfig.hevcConfig.repeatSPSPPS = 1;
    } else {
        e->config.profileGUID = NV_ENC_H264_PROFILE_HIGH_GUID;
        e->config.encodeCodecConfig.h264Config.idrPeriod = NVENC_INFINITE_GOPLENGTH;
        e->config.encodeCodecConfig.h264Config.repeatSPSPPS = 1;
    }

    NV_ENC_INITIALIZE_PARAMS *init = &e->init;
    init->version = NV_ENC_INITIALIZE_PARAMS_VER;
    init->encodeGUID = codec;
    init->presetGUID = NV_ENC_PRESET_P1_GUID;
    init->encodeWidth = width;
    init->encodeHeight = height;
    init->darWidth = width;
    init->darHeight = height;
    init->frameRateNum = e->fps;
    init->frameRateDen = 1;
    init->enableEncodeAsync = 0;
    init->enablePTD = 1;
    init->encodeConfig = &e->config;
    init->maxEncodeWidth = width;
    init->maxEncodeHeight = height;
    init->tuningInfo = NV_ENC_TUNING_INFO_ULTRA_LOW_LATENCY;
    init->bufferFormat = NV_ENC_BUFFER_FORMAT_NV12;
    s = e->api.nvEncInitializeEncoder(e->encoder, init);
    if (s != NV_ENC_SUCCESS) {
        fail(e, "initialize encoder", s, err, errlen);
        kessl_nvenc_close(e);
        return 0;
    }

    NV_ENC_CREATE_BITSTREAM_BUFFER bitstream;
    memset(&bitstream, 0, sizeof bitstream);
    bitstream.version = NV_ENC_CREATE_BITSTREAM_BUFFER_VER;
    s = e->api.nvEncCreateBitstreamBuffer(e->encoder, &bitstream);
    if (s != NV_ENC_SUCCESS) {
        fail(e, "create bitstream buffer", s, err, errlen);
        kessl_nvenc_close(e);
        return 0;
    }
    e->bitstream = bitstream.bitstreamBuffer;
    *out = e;
    return 1;
}

/* Registers an NV12 ID3D11Texture2D of the session's size. Returns NULL on failure. */
void *kessl_nvenc_register(KesslNvenc *e, void *texture, char *err, int errlen) {
    NV_ENC_REGISTER_RESOURCE r;
    memset(&r, 0, sizeof r);
    r.version = NV_ENC_REGISTER_RESOURCE_VER;
    r.resourceType = NV_ENC_INPUT_RESOURCE_TYPE_DIRECTX;
    r.width = e->width;
    r.height = e->height;
    r.resourceToRegister = texture;
    r.bufferFormat = NV_ENC_BUFFER_FORMAT_NV12;
    r.bufferUsage = NV_ENC_INPUT_IMAGE;
    NVENCSTATUS s = e->api.nvEncRegisterResource(e->encoder, &r);
    if (s != NV_ENC_SUCCESS) {
        fail(e, "register texture", s, err, errlen);
        return NULL;
    }
    return r.registeredResource;
}

void kessl_nvenc_unregister(KesslNvenc *e, void *registered) {
    e->api.nvEncUnregisterResource(e->encoder, registered);
}

/* Encodes a registered texture and hands the access unit to `sink` before returning. */
int kessl_nvenc_encode(KesslNvenc *e, void *registered, uint64_t pts, int force_idr, KesslSink sink, void *user,
                    char *err, int errlen) {
    NV_ENC_MAP_INPUT_RESOURCE map;
    memset(&map, 0, sizeof map);
    map.version = NV_ENC_MAP_INPUT_RESOURCE_VER;
    map.registeredResource = registered;
    NVENCSTATUS s = e->api.nvEncMapInputResource(e->encoder, &map);
    if (s != NV_ENC_SUCCESS)
        return fail(e, "map input", s, err, errlen);

    NV_ENC_PIC_PARAMS pic;
    memset(&pic, 0, sizeof pic);
    pic.version = NV_ENC_PIC_PARAMS_VER;
    pic.inputWidth = e->width;
    pic.inputHeight = e->height;
    pic.inputPitch = e->width;
    pic.encodePicFlags = force_idr ? (NV_ENC_PIC_FLAG_FORCEIDR | NV_ENC_PIC_FLAG_OUTPUT_SPSPPS) : 0;
    pic.inputTimeStamp = pts;
    pic.inputBuffer = map.mappedResource;
    pic.outputBitstream = e->bitstream;
    pic.bufferFmt = map.mappedBufferFmt;
    pic.pictureStruct = NV_ENC_PIC_STRUCT_FRAME;
    int ok = 1;
    s = e->api.nvEncEncodePicture(e->encoder, &pic);
    if (s == NV_ENC_SUCCESS) {
        NV_ENC_LOCK_BITSTREAM lock;
        memset(&lock, 0, sizeof lock);
        lock.version = NV_ENC_LOCK_BITSTREAM_VER;
        lock.outputBitstream = e->bitstream;
        s = e->api.nvEncLockBitstream(e->encoder, &lock);
        if (s == NV_ENC_SUCCESS) {
            sink(user, (const uint8_t *)lock.bitstreamBufferPtr, lock.bitstreamSizeInBytes,
                 lock.pictureType == NV_ENC_PIC_TYPE_IDR);
            e->api.nvEncUnlockBitstream(e->encoder, e->bitstream);
        } else {
            ok = fail(e, "lock bitstream", s, err, errlen);
        }
    } else if (s != NV_ENC_ERR_NEED_MORE_INPUT) {
        ok = fail(e, "encode picture", s, err, errlen);
    }
    e->api.nvEncUnmapInputResource(e->encoder, map.mappedResource);
    return ok;
}

/* Changes the target bitrate without a keyframe. */
int kessl_nvenc_set_bitrate(KesslNvenc *e, uint32_t bitrate, char *err, int errlen) {
    apply_bitrate(e, bitrate);
    NV_ENC_RECONFIGURE_PARAMS r;
    memset(&r, 0, sizeof r);
    r.version = NV_ENC_RECONFIGURE_PARAMS_VER;
    r.reInitEncodeParams = e->init;
    NVENCSTATUS s = e->api.nvEncReconfigureEncoder(e->encoder, &r);
    if (s != NV_ENC_SUCCESS)
        return fail(e, "reconfigure bitrate", s, err, errlen);
    return 1;
}
