/*
 * 批准的设备定义 —— 最外层设备报文 DevicePacket。
 * 两份待核对说明使用同名最外层结构；本文件是审核基准。
 */

#define DEVICE_PROTOCOL_VERSION 3

struct DevicePacket {
    uint32 sequence;        /* 报文序号 */
    frame_t frame;          /* 别名 frame_t -> Frame（定义于 link/frame.cs） */
    uint8   address[6];     /* 设备 MAC 地址 */
    char    label[8];       /* 设备标签 */
};

typedef DevicePacket device_packet_t;
