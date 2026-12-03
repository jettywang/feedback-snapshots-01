/*
 * 换依赖场景：被替换进来的传感器定义。
 * 类型名与别名全部保持不变，但 SensorReading / SensorPayload 的真实字段布局已改：
 *   - SensorReading.value 由 uint16 变为 uint32；
 *   - SensorReading 新增 unit 字段；
 *   - SensorPayload.sample_count 由 uint16 变为 uint32；
 *   - 别名 sensor_value_t 的真实目标由 uint16 变为 uint32。
 * 最外层 DevicePacket 的名字和直接字段完全不变。
 */

#define SENSOR_MAGIC 0x534E  /* 'SN' */

enum SensorKind : uint8 {
    KIND_TEMPERATURE = 1,
    KIND_PRESSURE    = 2,
    KIND_ACCEL       = 3,
};

struct SensorReading {
    uint32 value;        /* 布局变更：uint16 -> uint32 */
    int16  calibration;
    uint8  quality;
    uint8  unit;         /* 布局变更：新增字段 */
};

struct SensorPayload {
    SensorKind    kind;
    SensorReading reading;
    uint32        sample_count;  /* 布局变更：uint16 -> uint32 */
};

typedef SensorPayload sensor_payload_t;
typedef uint32 sensor_value_t;  /* 别名真实目标变更 */
