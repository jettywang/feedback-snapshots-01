/*
 * 批准的设备定义 —— 链路层帧（跨文件引用 sensor/sensor.cs 的 SensorPayload）。
 */

struct FrameHeader {
    uint16 sync;     /* 帧同步字 */
    uint8  version;  /* 帧版本 */
    uint8  flags;    /* 帧标志 */
};

struct Frame {
    FrameHeader   header;   /* 本地结构 */
    SensorPayload payload;  /* 来自 sensor/sensor.cs 的间接依赖 */
    uint16        crc;      /* CRC-16 */
};

typedef Frame frame_t;
typedef FrameHeader frame_header_t;
