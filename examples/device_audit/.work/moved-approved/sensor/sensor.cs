/*
 * 批准的设备定义 —— 传感器间接依赖（批准基线 v1）。
 * 安全审核核对的传递闭包中，DevicePacket -> Frame -> SensorPayload -> SensorReading。
 */

#define SENSOR_MAGIC 0x534E  /* 'SN' */

enum SensorKind : uint8 {
    KIND_TEMPERATURE = 1,
    KIND_PRESSURE    = 2,
    KIND_ACCEL       = 3,
};

struct SensorReading {
    uint16 value;        /* 原始读数（真实字段布局的一部分） */
    int16  calibration;  /* 有符号校准偏移 */
    uint8  quality;      /* 采样质量 */
};

struct SensorPayload {
    SensorKind    kind;          /* 本地枚举 SensorKind */
    SensorReading reading;       /* 间接引用的本地结构 */
    uint16        sample_count;  /* 采样数 */
};

typedef SensorPayload sensor_payload_t;
typedef uint16 sensor_value_t;
