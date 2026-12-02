# -*- coding: utf-8 -*-
"""Read-only Huawei probe catalogue, derived by hand from Gadgetbridge's
devices/huawei/packets/*.java.

payload_hex = the constructor's HuaweiTLV serialization: for every .put(tag)
or .put(tag, value), tag byte then base-128 varint length then value bytes;
an empty .put(tag) is tag + 0x00. put(int) = 4 bytes BE, put(short) = 2 bytes
BE, put(byte) = 1 byte. The bytes do NOT include the service/command header and
do NOT include any 0x81/0x7c wrapper that serialize() may add.

encrypted = the class' real isEncrypted flag (HuaweiPacket.java:271-274:
"Encryption is enabled by default, packets which don't use it must disable
it"; serialize() encrypts iff isEncrypted && areTransactionsCrypted()).
NOTE: `complete = true` is only the packet-reassembly flag, it does NOT mean
plaintext; of the probes below only PinCode and DeviceStatus set
isEncrypted = false explicitly.
"""

PROBES = [
    # DeviceConfig.BatteryLevel.Request
    {"name": "battery_level", "sid": 0x01, "cmd": 0x08, "encrypted": True, "payload_hex": "0100",
     "response_hint": "tag 0x01 = level, 0x02 = multi-level, 0x03 = status"},
    # DeviceConfig.ProductInfo.Request
    {"name": "product_info", "sid": 0x01, "cmd": 0x07, "encrypted": True, "payload_hex": None,
     "note": "payload branches on HuaweiDeviceType (ctor arg); BR/BLE/SMART = empty tags 0x01,0x02,0x07,0x09,0x0a,0x11,0x12,0x16,0x1a,0x1d,0x1e,0x1f,0x20,0x21,0x22,0x23; AW = 0x01,0x02,0x03,0x07,0x09,0x0a,0x0c,0x11",
     "response_hint": "0x03 hw version, 0x07 sw version, 0x09 serial, 0x0a model, 0x11 name"},
    # DeviceConfig.ActivityType.Request
    {"name": "activity_type", "sid": 0x01, "cmd": 0x12, "encrypted": True, "payload_hex": "0100",
     "response_hint": "Response.parseTlv is empty; activity-type list is left unparsed"},
    # DeviceConfig.DeviceStatus.Request
    {"name": "device_status", "sid": 0x01, "cmd": 0x16, "encrypted": False, "payload_hex": "0100",
     "note": "query form askStatus=true; the notify form passes false and sends tag 0x02 = 0x00 instead",
     "response_hint": "tag 0x01 = status byte (absent on some models)"},
    # DeviceConfig.DndLiftWristType.Request
    {"name": "dnd_lift_wrist_type", "sid": 0x01, "cmd": 0x1D, "encrypted": True, "payload_hex": "0100",
     "response_hint": "tag 0x01 = short dnd lift-wrist type"},
    # DeviceConfig.GetDefaultSwitch.Request
    {"name": "default_switch", "sid": 0x01, "cmd": 0x21, "encrypted": True, "payload_hex": "0100",
     "response_hint": "Response.parseTlv is empty; switch states are left unparsed"},
    # DeviceConfig.PinCode.Request -- deliberately NOT probed: it starts a new
    # pairing exchange and would disturb the session we are already in.
    # DeviceConfig.SettingRelated.Request
    {"name": "setting_related", "sid": 0x01, "cmd": 0x31, "encrypted": True, "payload_hex": "010002000300040005000600",
     "response_hint": "tag 0x02 bitmap = file support (bit1 truSleep, bit2 rri, bit3 gps new sync)"},
    # DeviceConfig.ExpandCapability.Request
    {"name": "expand_capability", "sid": 0x01, "cmd": 0x37, "encrypted": True, "payload_hex": "0100",
     "response_hint": "tag 0x01 = expand-capability bitmap"},
    # DeviceConfig.WearStatus.Request
    {"name": "wear_status", "sid": 0x01, "cmd": 0x3D, "encrypted": True, "payload_hex": "0100",
     "response_hint": "Response.parseTlv is empty; wear state is left unparsed"},
    # Notifications.NotificationConstraints.Request
    {"name": "notification_constraints", "sid": 0x02, "cmd": 0x02, "encrypted": True, "payload_hex": "0100",
     "response_hint": "0x81->0x82->0x90->0x91: 0x12 type, 0x13 format, 0x14 text length"},
    # Notifications.NotificationCapabilities.Request
    {"name": "notification_capabilities", "sid": 0x02, "cmd": 0x05, "encrypted": True, "payload_hex": "0100",
     "response_hint": "tag 0x01 = notification capability byte"},
    # Contacts.ContactsCount.Request
    {"name": "contacts_count", "sid": 0x03, "cmd": 0x02, "encrypted": True, "payload_hex": "01000200",
     "response_hint": "tag 0x01 = max contact count"},
    # FitnessData.FitnessTotals.Request
    {"name": "fitness_totals", "sid": 0x07, "cmd": 0x03, "encrypted": True, "payload_hex": "0100",
     "response_hint": "0x81->0x83 entries: 0x05 steps, 0x06 calories, 0x07 distance"},
    # Alarms.EventAlarmsList.Request
    {"name": "event_alarms_list", "sid": 0x08, "cmd": 0x03, "encrypted": True, "payload_hex": "0100",
     "response_hint": "0x81->0x82 list of event alarms"},
    # Alarms.SmartAlarmList.Request
    {"name": "smart_alarm_list", "sid": 0x08, "cmd": 0x04, "encrypted": True, "payload_hex": "0100",
     "response_hint": "0x81->0x82 single smart alarm"},
    # FileDownloadService0A.FileDownloadInit.DebugFilesRequest
    {"name": "debug_files_list", "sid": 0x0A, "cmd": 0x01, "encrypted": True, "payload_hex": "",
     "response_hint": "tag 0x01 = ';'-separated file names (or 0x8b/0x8c/0x0d for GPS)"},
    # Weather.WeatherSupport.Request
    {"name": "weather_support", "sid": 0x0F, "cmd": 0x02, "encrypted": True, "payload_hex": "0100",
     "response_hint": "tag 0x01 = weather feature bitmap"},
    # Weather.WeatherExtendedSupport.Request
    {"name": "weather_ext_support", "sid": 0x0F, "cmd": 0x06, "encrypted": True, "payload_hex": "0100",
     "response_hint": "tag 0x01 short = time/source/icon bitmap"},
    # Weather.WeatherSunMoonSupport.Request
    {"name": "weather_sun_moon_support", "sid": 0x0F, "cmd": 0x0A, "encrypted": True, "payload_hex": "0100",
     "response_hint": "tag 0x01 int = sunrise/sunset + moon-phase bitmap"},
    # Workout.WorkoutCapability.Request
    {"name": "workout_capability", "sid": 0x17, "cmd": 0x15, "encrypted": True, "payload_hex": "0100",
     "response_hint": "tag 0x01 flags; 0x02 bit = new step data support"},
    # GpsAndTime.GpsParameters.Request
    {"name": "gps_parameters", "sid": 0x18, "cmd": 0x01, "encrypted": True, "payload_hex": "8100",
     "response_hint": "0x81 sub-TLV: 0x02 bitmap, 0x03 format, 0x04 per-message, 0x05 threshold"},
    # MusicControl.MusicInfoParams.Request
    {"name": "music_info_params", "sid": 0x25, "cmd": 0x04, "encrypted": True, "payload_hex": "010002000300",
     "response_hint": "0x01 frameCount, 0x02 free space, 0x03 formats, 0x04/0x05 counts, 0x86 pages"},
    # MusicControl.MusicPlaylists.Request
    {"name": "music_playlists", "sid": 0x25, "cmd": 0x06, "encrypted": True, "payload_hex": "0100",
     "response_hint": "0x81->0x82 playlists (0x03 id, 0x04 name, 0x05 frameCount)"},
    # MusicControl.ExtendedMusicInfoParams.Request
    {"name": "extended_music_info_params", "sid": 0x25, "cmd": 0x0D, "encrypted": True,
     "payload_hex": "01000200030004000500",
     "response_hint": "0x01 space, 0x02 formats, 0x03 max music, 0x04 max playlists, 0x05 unknown"},
    # Watchface.WatchfaceParams.Request
    {"name": "watchface_params", "sid": 0x27, "cmd": 0x01, "encrypted": True,
     "payload_hex": "010002000300040005000e000f00",
     "response_hint": "0x01 maxVersion, 0x02 width, 0x03 height, 0x04 file types, 0x05 sort, 0x06 versions"},
    # Watchface.DeviceWatchInfo.Request
    {"name": "device_watch_info", "sid": 0x27, "cmd": 0x02, "encrypted": True, "payload_hex": "0100060103",
     "response_hint": "0x81->0x82 watchfaces (0x03 file, 0x04 version, 0x05 type bits)"},
    # App.AppNames.Request
    {"name": "installed_app_names", "sid": 0x2A, "cmd": 0x03, "encrypted": True, "payload_hex": "8100",
     "response_hint": "0x81->0x82 apps (0x03 package, 0x04 version, 0x06 name)"},
    # App.AppInfoParams.Request
    {"name": "app_info_params", "sid": 0x2A, "cmd": 0x06, "encrypted": True, "payload_hex": "8100",
     "response_hint": "0x81->0x82: 0x03 type, 0x04 api level, 0x05 os, 0x07/0x08 width/height"},
]
