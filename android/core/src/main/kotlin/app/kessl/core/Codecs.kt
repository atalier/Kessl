package app.kessl.core

import android.media.MediaCodecInfo
import android.media.MediaCodecList
import android.util.Log

/** Which codecs to offer the host, from what this device decodes in hardware. */
object Codecs {
    enum class Preference { AUTO, H264, HEVC }

    private data class Decoder(val name: String, val maxWidth: Int, val maxHeight: Int)

    private fun hardwareDecoder(mime: String): Decoder? {
        val infos = MediaCodecList(MediaCodecList.REGULAR_CODECS).codecInfos
        return infos
            .filter { !it.isEncoder && it.supportedTypes.any { t -> t.equals(mime, ignoreCase = true) } }
            .filter { !it.name.endsWith(".secure") && isHardware(it) }
            .mapNotNull {
                val video = it.getCapabilitiesForType(mime).videoCapabilities ?: return@mapNotNull null
                Decoder(it.name, video.supportedWidths.upper, video.supportedHeights.upper)
            }
            .maxByOrNull { it.maxWidth * it.maxHeight }
    }

    private fun isHardware(info: MediaCodecInfo): Boolean =
        if (android.os.Build.VERSION.SDK_INT >= 29) info.isHardwareAccelerated
        else !info.name.startsWith("OMX.google.") && !info.name.startsWith("c2.android.")

    /**
     * Codec ids for [Native.start], best first. The host streams its display at full size, so
     * with [Preference.AUTO] the codec decoding the largest pictures (HEVC on most TVs, up to
     * 4K) comes first.
     */
    fun offer(preference: Preference): IntArray {
        val h264 = hardwareDecoder("video/avc")
        val hevc = hardwareDecoder("video/hevc")
        Log.i("kessl", "hardware decoders: H.264 $h264, HEVC $hevc")
        val available = buildList {
            if (h264 != null) add(Native.CODEC_H264 to h264)
            if (hevc != null) add(Native.CODEC_HEVC to hevc)
        }
        val ordered = when (preference) {
            Preference.H264 -> available.sortedBy { if (it.first == Native.CODEC_H264) 0 else 1 }
            Preference.HEVC -> available.sortedBy { if (it.first == Native.CODEC_HEVC) 0 else 1 }
            Preference.AUTO -> available.sortedByDescending { it.second.maxWidth * it.second.maxHeight }
        }
        // no hardware decoder reported: let the host try H.264 anyway
        return ordered.map { it.first }.ifEmpty { listOf(Native.CODEC_H264) }.toIntArray()
    }
}
