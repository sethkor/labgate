# UniFi Protect: labgate and Home Assistant compared

labgate should be able to do at least what Home Assistant's UniFi Protect integration can. This page goes through
everything that integration has, and every call of the library it uses (uiprotect), and says whether labgate has it.

**In short:** most of it works with the API key alone. Past pictures, exported video and past events need [a local
user](devices.md#9-past-pictures-video-and-events) too. What's still missing is in four issues:
[details of cameras and the recorder](https://github.com/sethkor/labgate/issues/206),
[more settings](https://github.com/sethkor/labgate/issues/207),
[restarting, adopting and removing devices](https://github.com/sethkor/labgate/issues/208) and
[number plates and card IDs live](https://github.com/sethkor/labgate/issues/209).

**How it was made:** by reading, on 2026-12-26, not by trying each call. "Yes" means that Ubiquiti's reference has the
call and labgate can send it; anything that changes something also needs a `writes:` line. The sources:

- Ubiquiti's [Protect API reference](https://developer.ui.com/protect/), version 7.4.119, for the integration API
- [Home Assistant's integration](https://www.home-assistant.io/integrations/unifiprotect/), its source at
  `9fa716d4a542`
- [uiprotect](https://github.com/uilibs/uiprotect), its source at `15e810e15271`, for the private API, which Ubiquiti
  doesn't document

**Short forms in the tables:** `I` is `/proxy/protect/integration/v1`, and `P` is `/proxy/protect/api`. `WS-dev` and
`WS-ev` are the integration API's `devices` and `events` feeds, which labgate [listens
to](design.md#listen-a-devices-events-for-a-while). `WS-P` is the private feed. `boot` is `GET P/bootstrap`, which
labgate refuses because its answer holds secrets.

## Binary sensors

| Capability | labgate | Integration API (API key) | Private API |
|---|---|---|---|
| Camera `motion` | yes | WS-ev `motion` | WS-P, boot |
| Camera `smart_obj_any`, `_person`, `_vehicle`, `_animal` | yes | WS-ev `smartDetectZone/Line/LoiterZone`; GET I/cameras (settings) | WS-P, boot |
| Camera `smart_audio_any`, `_smoke`, `_cmonx`, `_siren`, `_baby_cry`, `_speak`, `_bark`, `_car_alarm`, `_car_horn`, `_glass_break` | yes | WS-ev `smartAudioDetect`; GET I/cameras | WS-P, boot |
| Camera `dark` | no: [issue 206](https://github.com/sethkor/labgate/issues/206) | — | boot, WS-P `isDark` |
| Camera `system_sounds` (read) | no: [issue 206](https://github.com/sethkor/labgate/issues/206) | — | boot `speakerSettings.areSystemSoundsEnabled` |
| Camera `motion_enabled` (read) | no: [issue 206](https://github.com/sethkor/labgate/issues/206) | — | boot `recordingSettings.enableMotionDetection` |
| Camera `track_person` (read) | no: [issue 206](https://github.com/sethkor/labgate/issues/206) | — | boot `smartDetectSettings.autoTrackingObjectTypes` |
| Light `dark`, `motion` | yes | GET I/lights (`isDark`, `isPirMotionDetected`), WS-dev | boot |
| Sensor `door` (with mount type), `leak`, `motion`, `tampering`, `battery_low` | yes | GET I/sensors, WS-dev, WS-ev | boot |
| Sensor `status_light` (read) | no: [issue 206](https://github.com/sethkor/labgate/issues/206) | — | boot `ledSettings` |
| Relay inputs | yes | GET I/relays, WS-dev, WS-ev `relayInputChanged` | — |
| Fob `battery_low` | yes | GET I/fobs | — |
| NVR disk health (per disk) | no: [issue 206](https://github.com/sethkor/labgate/issues/206) | — | boot `nvr.systemInfo.ustorage.disks` |

## Sensors

| Capability | labgate | Integration API (API key) | Private API |
|---|---|---|---|
| Sense `battery_level`, `light_level`, `humidity_level`, `temperature_level`, `signal_quality`, `signal_strength` | yes | GET I/sensors | boot |
| Sense `door_last_trip_time`, `motion_last_trip_time`, `tampering_last_trip_time` | yes | GET I/sensors (`*At`) | boot |
| Sense `alarm_sound` | yes | WS-ev `sensorAlarm` (`alarmType`); GET I/sensors `alarmTriggeredAt` | boot, event metadata |
| Light `motion_last_trip_time` | yes | GET I/lights `lastMotion` | boot |
| Fob battery, signal strength, signal quality, status | yes | GET I/fobs | — |
| Camera `wifi_signal` | no: [issue 206](https://github.com/sethkor/labgate/issues/206) | — | boot `wifiConnectionState` |
| Camera `recording_mode`, `infrared`, `chime_type` (read-only forms) | no: [issue 206](https://github.com/sethkor/labgate/issues/206) | — | boot |
| Chime `last_ring` | no: [issue 206](https://github.com/sethkor/labgate/issues/206) | — | boot `lastRing` |
| Chime `volume` (read) | no: [issue 206](https://github.com/sethkor/labgate/issues/206) | GET I/chimes `ringSettings[].volume` (per camera only) | boot `volume` |
| Viewer `viewer` (current liveview name) | yes | GET I/viewers + I/liveviews | boot |
| NVR `storage_utilization`, `record_rotating`, `record_timelapse`, `record_detections`, `resolution_HD`, `resolution_4K`, `resolution_free`, `record_capacity` | no: [issue 206](https://github.com/sethkor/labgate/issues/206) | — | boot / GET P/nvr `storageStats` |

## Events (event entities)

| Capability | labgate | Integration API (API key) | Private API |
|---|---|---|---|
| `doorbell` ring | yes | WS-ev `ring` | WS-P |
| `motion_detection`, `smart_detection`, `sound_detection`, `package` | yes | WS-ev | WS-P |
| `fingerprint` (identified / not, user) | yes | WS-ev `fingerprintIdentified` (`ulpId`); GET I/ulp-users | WS-P, GET P/ulp-users |
| `nfc` (scanned, user) | yes (the person, not the card ID) | WS-ev `nfcCardScanned` (`ulpId` only); GET I/ulp-users | WS-P |
| `nfc` card ID `nfc_id` | no: [issue 209](https://github.com/sethkor/labgate/issues/209). A past event has it, with a local user | — | WS-P `metadata.nfc.nfcId`, GET P/keyrings |
| `vehicle` (plate, colour/type, confidence, best-shot time) | no: [issue 209](https://github.com/sethkor/labgate/issues/209). A past event has it, with a local user | — (detection only, no thumbnails or plate in spec) | WS-P `metadata.detectedThumbnails` |
| Fob `keyfob` button | yes | WS-ev `sensorButtonPressed` | — |
| Alarm Hub and Alarm Hub input events | yes | GET I/alarm-hubs; WS-ev `alarmHub*` | — |
| Sense `alarm` (smoke/CO), `maintenance` (self test, faults, battery, cleaning, end of life) | yes | WS-ev `sensorAlarm`, `sensorSmoke*`, `sensorCoFault` | — |

## Switches

| Capability | labgate | Integration API (API key) | Private API |
|---|---|---|---|
| Camera `status_light`, `high_fps` | yes | PATCH I/cameras/{id} `ledSettings.isEnabled`, `videoMode` | PATCH P/cameras/{id} |
| Camera `osd_name`, `osd_date`, `osd_logo`, `osd_bitrate` | yes | PATCH I/cameras/{id} `osdSettings` | PATCH P/cameras/{id} |
| Camera `smart_person`, `_vehicle`, `_animal`, `_package`, `_licenseplate`, `_smoke`, `_cmonx`, `_siren`, `_baby_cry`, `_speak`, `_bark`, `_car_alarm`, `_car_horn`, `_glass_break` | yes | PATCH I/cameras/{id} `smartDetectSettings.objectTypes/audioTypes` | PATCH P/cameras/{id} |
| Camera `system_sounds` | no: [issue 207](https://github.com/sethkor/labgate/issues/207) | — | PATCH P/cameras/{id} `speakerSettings.areSystemSoundsEnabled` |
| Camera `color_night_vision` | no: [issue 207](https://github.com/sethkor/labgate/issues/207) | — | PATCH P/cameras/{id} `ispSettings.isColorNightVisionEnabled` |
| Camera `motion` (motion recording detection) | no: [issue 207](https://github.com/sethkor/labgate/issues/207) | — | PATCH P/cameras/{id} `recordingSettings.enableMotionDetection` |
| Camera `track_person` | no: [issue 207](https://github.com/sethkor/labgate/issues/207) | — | PATCH P/cameras/{id} `smartDetectSettings.autoTrackingObjectTypes` |
| Camera `privacy_mode` | no: [issue 207](https://github.com/sethkor/labgate/issues/207) | — (mic volume only) | PATCH P/cameras/{id} privacy zone + `micVolume` + `recordingSettings.mode` |
| Sense `motion`, `temperature`, `humidity`, `light`, `alarm` enables | yes | PATCH I/sensors/{id} `*Settings.isEnabled` | PATCH P/sensors/{id} |
| Sense `status_light` | no: [issue 207](https://github.com/sethkor/labgate/issues/207) | — | PATCH P/sensors/{id} `ledSettings.isEnabled` |
| Light `status_light` | yes | PATCH I/lights/{id} `lightDeviceSettings.isIndicatorEnabled` | PATCH P/lights/{id} |
| Relay output on/off | yes | POST I/relays/{id}/outputs/{outputId}/activate | — |

## Selects

| Capability | labgate | Integration API (API key) | Private API |
|---|---|---|---|
| Camera `recording_mode` | no: [issue 207](https://github.com/sethkor/labgate/issues/207) | — | PATCH P/cameras/{id} `recordingSettings.mode` |
| Camera `infrared` | no: [issue 207](https://github.com/sethkor/labgate/issues/207) | — | PATCH P/cameras/{id} `ispSettings.irLedMode` |
| Camera `chime_type` | no: [issue 207](https://github.com/sethkor/labgate/issues/207) | — | PATCH P/cameras/{id} `chimeDuration` |
| Camera `hdr_mode` | yes | PATCH I/cameras/{id} `hdrType` | — |
| Camera `doorbell_text` (choose) | yes | PATCH I/cameras/{id} `lcdMessage`; options GET I/nvrs `doorbellSettings` | PATCH P/cameras/{id} |
| Light `light_motion` mode | yes | PATCH I/lights/{id} `lightModeSettings` | PATCH P/lights/{id} |
| Viewer `viewer` liveview | yes | PATCH I/viewers/{id} `liveview` | PATCH P/viewers/{id} |
| PTZ patrol: start, stop, active slot | yes | POST I/cameras/{id}/ptz/patrol/start/{slot}, .../patrol/stop; GET I/cameras `activePatrolSlot` | — |
| PTZ patrol: list and names | no: [issue 206](https://github.com/sethkor/labgate/issues/206) | — | GET P/cameras/{id}/ptz/patrol |
| NVR arm profile | yes | GET I/arm-profiles, PATCH I/arm-profiles/settings | — |

## Numbers, text

| Capability | labgate | Integration API (API key) | Private API |
|---|---|---|---|
| Camera `mic_level` | yes | PATCH I/cameras/{id} `micVolume` | PATCH P/cameras/{id} |
| Camera `wdr_value`, `zoom_position`, `icr_lux` | no: [issue 207](https://github.com/sethkor/labgate/issues/207) | — | PATCH P/cameras/{id} `ispSettings.wdr / zoomPosition / icrCustomValue` |
| Camera `system_sounds_volume`, `doorbell_ring_volume` | no: [issue 207](https://github.com/sethkor/labgate/issues/207) | — | PATCH P/cameras/{id} `speakerSettings.volume / ringVolume` |
| Camera `chime_duration` | no: [issue 207](https://github.com/sethkor/labgate/issues/207) | — | PATCH P/cameras/{id} `chimeDuration` |
| Light `sensitivity`, `duration` | yes | PATCH I/lights/{id} `lightDeviceSettings.pirSensitivity / pirDuration` | PATCH P/lights/{id} |
| Sense `sensitivity` | yes | PATCH I/sensors/{id} `motionSettings.sensitivity` | PATCH P/sensors/{id} |
| Chime `volume` (all cameras) | yes (to set; to read, per camera only) | PATCH I/chimes/{id} `ringSettings` | boot |
| Chime per-doorbell ring volume | yes | GET/PATCH I/chimes/{id} `ringSettings` | — |
| Text `doorbell` (custom LCD text) | yes | PATCH I/cameras/{id} `lcdMessage` `CUSTOM_MESSAGE` | PATCH P/cameras/{id} |

## Buttons

| Capability | labgate | Integration API (API key) | Private API |
|---|---|---|---|
| `reboot` (camera, light, viewer, chime, sensor) | no: [issue 208](https://github.com/sethkor/labgate/issues/208) | — | POST P/{model}s/{id}/reboot |
| `unadopt` | no: [issue 208](https://github.com/sethkor/labgate/issues/208) | — | DELETE P/{model}s/{id} |
| `adopt` | no: [issue 208](https://github.com/sethkor/labgate/issues/208) | — | POST P/devices/adopt `{"<models>":{"<id>":{}}}` |
| Sense `clear_tamper` | no: [issue 208](https://github.com/sethkor/labgate/issues/208) | — | POST P/sensors/{id}/clear-tamper-flag |
| Chime `play` | no: [issue 207](https://github.com/sethkor/labgate/issues/207) | — (no chime play path in spec) | POST P/chimes/{id}/play-speaker `volume, repeatTimes, ringtoneId, trackNo` |
| Chime `play_buzzer` | no: [issue 207](https://github.com/sethkor/labgate/issues/207) | — | POST P/chimes/{id}/play-buzzer |

## Camera, light, siren, media player, alarm panel

| Capability | labgate | Integration API (API key) | Private API |
|---|---|---|---|
| Camera entities high/medium/low/package: stream URL | yes | GET, POST, DELETE I/cameras/{id}/rtsps-stream | boot `channels[].rtspAlias` |
| Live still image | yes | GET I/cameras/{id}/snapshot `highQuality, channel=package` | GET P/cameras/{id}/snapshot `ts, force, w, h` |
| Camera enable/disable motion detection | no: [issue 207](https://github.com/sethkor/labgate/issues/207) | — | PATCH P/cameras/{id} |
| Camera `is_recording`; width/height/fps/bitrate attributes | no: [issue 206](https://github.com/sethkor/labgate/issues/206) | — | boot |
| Floodlight on/off, brightness | yes | PATCH I/lights/{id} `isLightForceEnabled, lightDeviceSettings.ledLevel` | — |
| Siren on, off, duration, volume | yes | POST I/sirens/{id}/play `duration`, /stop; PATCH I/sirens/{id} `volume` | — |
| Camera speaker: play media, stop (talkback) | yes (the session only: the sound goes straight to the camera) | POST I/cameras/{id}/talkback-session, then RTP to camera | — |
| Camera speaker volume | no: [issue 207](https://github.com/sethkor/labgate/issues/207) | — | PATCH P/cameras/{id} `speakerSettings.speakerVolume` |
| Media player browse media (audio) | out of scope: Home Assistant media browser | — | — |
| NVR alarm panel arm/disarm, state | yes | POST I/arm-profiles/enable, /disable; GET I/nvrs `armMode` | — |
| External (global) arm profile panels | yes | GET I/external/arm-profiles; POST .../{id}/actions/arm, disarm; live via `I/subscribe/updates` | — |

## Service actions

| Capability | labgate | Integration API (API key) | Private API |
|---|---|---|---|
| `add_doorbell_text`, `remove_doorbell_text` | no: [issue 207](https://github.com/sethkor/labgate/issues/207) | — (read only, I/nvrs) | PATCH P/nvr `doorbellSettings.customMessages` |
| `set_chime_paired_doorbells` | yes | PATCH I/chimes/{id} `cameraIds` | — |
| `remove_privacy_zone` | no: [issue 207](https://github.com/sethkor/labgate/issues/207) | — | PATCH P/cameras/{id} `privacyZones` |
| `get_user_keyring_info` | no: [issue 206](https://github.com/sethkor/labgate/issues/206) | I/ulp-users gives users only | GET P/keyrings, P/ulp-users |
| `ptz_goto_preset` by slot or `home` (-1) | yes | POST I/cameras/{id}/ptz/goto/{slot} | — |
| `ptz_goto_preset` by preset name | no: [issue 206](https://github.com/sethkor/labgate/issues/206) | — (no preset list) | GET P/cameras/{id}/ptz/preset |
| `trigger_alarm_webhook` | yes | POST I/alarm-manager/webhook/{id} | — |

## Media source and views

| Capability | labgate | Integration API (API key) | Private API |
|---|---|---|---|
| Browse event history (console, camera, all/ring/motion/smart/audio, 24h/7d/30d/month/day) | **with a local user** | — (live WS only) | GET P/events `start,end,types,limit` |
| Resolve one event | **with a local user** | — | GET P/events/{id} |
| Event thumbnails in browser; `eventthumb` playback | **with a local user** | — | GET P/events/{id}/thumbnail `w,h` |
| Event clip playback | **with a local user** | — | GET P/video/export `camera,start,end` |
| Recording start date for month list | no: [issue 206](https://github.com/sethkor/labgate/issues/206) | — | boot |
| Camera folder thumbnail | yes | GET I/cameras/{id}/snapshot | — |
| `ThumbnailProxyView` | **with a local user** | — | GET P/events/{id}/thumbnail |
| `SnapshotProxyView` (historical frame) | **with a local user** | — | GET P/cameras/{id}/recording-snapshot `ts,w,h` |
| `VideoProxyView`, `VideoEventProxyView` | **with a local user** | — | GET P/video/export (+ GET P/events/{id}) |

## Triggers and integration plumbing

| Capability | labgate | Integration API (API key) | Private API |
|---|---|---|---|
| Automation triggers from event entities (ring, motion, smart, audio, alarm) | yes | WS-ev | WS-P |
| Live device state | yes | WS-dev | WS-P |
| Adopt notifications, newly adopted device | yes | WS-dev `add` | WS-P `deviceAdopted` |
| Config flow, reauth, discovery, repairs (RTSP enable, cloud user), migrations | out of scope: Home Assistant internals (the RTSP repair's POST is listed above) | — | — |
| Diagnostics download | out of scope: Home Assistant feature, anonymised dump | GETs above | boot |
| Auto-create API key at setup | out of scope: UniFi OS users API, mints a secret | — | POST /proxy/users/api/v2/user/self/keys `{"name"}` |

## uiprotect public-API methods (all in the integration API)

| Methods | labgate | Integration API (API key) | Private API |
|---|---|---|---|
| `get_meta_info`, `get_nvr_public`, `resolve_nvr_mac`, `get_arm_manager_settings_public` | yes | GET I/meta/info, I/nvrs | boot |
| `get_cameras_public`, `get_camera_public`, `update_camera_public`, `disable_camera_mic_permanently_public` (irreversible) | yes | GET I/cameras[/{id}], PATCH I/cameras/{id}, POST .../disable-mic-permanently | — |
| `get_public_api_camera_snapshot` | yes | GET I/cameras/{id}/snapshot | — |
| `create_/get_/delete_camera_rtsps_streams` (+ priming) | yes | POST/GET/DELETE I/cameras/{id}/rtsps-stream `qualities` | — |
| `create_talkback_session_public` | yes | POST I/cameras/{id}/talkback-session | — |
| `ptz_goto_preset_public`, `ptz_patrol_start_public`, `ptz_patrol_stop_public` | yes | POST I/cameras/{id}/ptz/... | — |
| `create_pos_transaction_public` | yes | POST I/pos/cameras/{id}/transactions | — |
| `get_lights_public`, `get_light_public`, `update_light_public` | yes | GET/PATCH I/lights | — |
| `get_chimes_public`, `get_chime_public`, `update_chime_public` | yes | GET/PATCH I/chimes | — |
| `get_sensors_public`, `get_sensor_public`, `update_sensor_public` | yes | GET/PATCH I/sensors | — |
| `get_sirens_public`, `get_siren_public`, `update_siren_public`, `play_siren_public`, `stop_siren_public`, `test_siren_sound_public` | yes | I/sirens[/{id}], /play, /stop, /test-sound | — |
| `get_relays_public`, `get_relay_public`, `update_relay_public`, `activate_relay_output_public` | yes | I/relays..., /outputs/{outputId}/activate | — |
| `get_fobs_public`, `get_fob_public`, `update_fob_public` | yes | GET/PATCH I/fobs | — |
| `get_speakers_public`, `get_speaker_public`, `update_speaker_public`, `test_speaker_sound_public`, `stop_speaker_siren_public` | yes | I/speakers..., /test-sound, /stop-siren | — |
| `get_bridges_public`, `get_bridge_public`, `update_bridge_public` | yes | GET/PATCH I/bridges | — |
| `get_link_stations_public`, `get_link_station_public`, `update_link_station_public`, `get_alarm_hubs_public`, `get_alarm_hub_public`, `update_alarm_hub_public`, `trigger_alarm_hub_output_public` | yes | I/link-stations, I/alarm-hubs, /outputs/{outputId}/trigger | — |
| `get_viewers_public`, `get_viewer_public`, `update_viewer_public` | yes | GET/PATCH I/viewers | — |
| `get_liveviews_public`, `get_liveview_public`, `create_liveview_public`, `update_liveview_public` | yes | GET/POST/PATCH I/liveviews | — |
| `send_alarm_webhook_public` | yes | POST I/alarm-manager/webhook/{id} | — |
| `get_/create_/update_/delete_arm_profile_public`, `set_current_arm_profile_public`, `enable_/disable_arm_alarm_public` | yes | I/arm-profiles... | — |
| `get_/create_/update_/delete_external_arm_profile(s)_public`, `arm_/disarm_external_arm_profile_public` | yes | I/external/arm-profiles... | — |
| `get_users_public`, `get_user_public`, `get_ulp_users_public`, `get_ulp_user_public` | yes | GET I/users, I/ulp-users | — |
| `get_files_public`, `upload_file_public` | yes | GET/POST I/files/{fileType} (POST is multipart) | — |
| `update_public`, `refresh_public_store` (bulk GETs) | yes | the GETs above | — |
| `subscribe_devices*`, `subscribe_events*`, external-arm websocket | yes | WS-dev, WS-ev, `I/subscribe/updates` | — |

## uiprotect private-API methods

| Methods | labgate | Integration API (API key) | Private API |
|---|---|---|---|
| `authenticate`, `ensure_authenticated`, `_reauthenticate` | the gateway does this itself | — (X-API-KEY) | POST /api/auth/login |
| `update`, `get_bootstrap` | no: [issue 206](https://github.com/sethkor/labgate/issues/206) | partial: per-model GETs | GET P/bootstrap, P/keyrings, P/ulp-users |
| `get_nvr` | no: [issue 206](https://github.com/sethkor/labgate/issues/206) | partial: I/nvrs | GET P/nvr |
| `get_device`, `get_device_raw` | no: [issue 206](https://github.com/sethkor/labgate/issues/206) | partial: I/{models}/{id} | GET P/{model}s/{id} |
| `get_event` | **with a local user** | — | GET P/events/{id} |
| `get_events_raw`, `_get_event_paginate` | **with a local user** | — | GET P/events |
| `get_camera_snapshot` (live) | yes | I/cameras/{id}/snapshot (no w/h) | GET P/cameras/{id}/snapshot |
| `get_camera_snapshot(dt=)` | **with a local user** | — | GET P/cameras/{id}/recording-snapshot |
| `get_camera_video`, `Camera.get_video` (inc. timelapse) | **with a local user** | — | GET P/video/export |
| `get_event_thumbnail` | **with a local user** | — | GET P/events/{id}/thumbnail |
| `get_presets_ptz_camera`, `get_patrols_ptz_camera` | no: [issue 206](https://github.com/sethkor/labgate/issues/206) | — | GET P/cameras/{id}/ptz/preset, /patrol |
| `update_device`, `save_device`, `queue_update` (all model setters) | no: [issue 207](https://github.com/sethkor/labgate/issues/207) | partial: I PATCH fields only | PATCH P/{model}s/{id} |
| `set_name` | yes | PATCH I/{models}/{id} `name` | PATCH P/{model}s/{id} |
| `set_ssh` | no: [issue 208](https://github.com/sethkor/labgate/issues/208) | — | PATCH P/{model}s/{id} `isSshEnabled` |
| `set_mount_type` | no: [issue 207](https://github.com/sethkor/labgate/issues/207) | — | PATCH P/sensors/{id} `mountType` |
| `set_paired_camera` (light, sensor) | no: [issue 207](https://github.com/sethkor/labgate/issues/207) | — | PATCH P/lights or sensors/{id} `camera` |
| `update_nvr`, `set_insights`, `set_analytics`, `set_anonymous_analytics` | no: [issue 207](https://github.com/sethkor/labgate/issues/207) | — | PATCH P/nvr |
| `reboot_nvr` | no: [issue 208](https://github.com/sethkor/labgate/issues/208) | — | POST P/nvr/reboot |
| `reboot_device`, `unadopt_device`, `adopt_device`, `play_speaker`, `play_buzzer`, `clear_tamper_sensor` | no: issues [207](https://github.com/sethkor/labgate/issues/207) (chimes) and [208](https://github.com/sethkor/labgate/issues/208) (the rest) | — | see Buttons |
| `create_api_key` | out of scope: not Protect, mints a secret | — | POST /proxy/users/api/v2/user/self/keys |
| Private websocket (`subscribe_websocket`) | no: [issue 209](https://github.com/sethkor/labgate/issues/209) | partial: WS-dev, WS-ev | WS-P |
| `test_util` sample generator: list GETs | out of scope: a developer tool | I list GETs | GET P/cameras, lights, viewers, sensors, chimes, liveviews |

## Not in Home Assistant or uiprotect

| Capability | labgate | Integration API (API key) | Private API |
|---|---|---|---|
| Event heatmap image | no: nobody has published a call for it | — | not known (events carry a `heatmap` id; no call in either source) |
| Animated event thumbnail | no: nobody has published a call for it | — | not known |
| Video export prepare/download variants | no: nobody has published a call for it | — | not known |
