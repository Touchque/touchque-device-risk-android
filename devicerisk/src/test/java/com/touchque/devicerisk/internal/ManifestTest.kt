package com.touchque.devicerisk.internal

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Test
import org.w3c.dom.Element
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory

/**
 * The merged manifest the library hands to apps: exactly INTERNET and
 * ACCESS_NETWORK_STATE, no <queries>, no components. The build passes its
 * path (devicerisk/build.gradle.kts).
 */
class ManifestTest {
    @Test
    fun mergedManifestHasExactlyTwoPermissions() {
        val path = System.getProperty("touchque.mergedManifest")
        assertNotNull("the build passes -Dtouchque.mergedManifest", path)
        val doc = DocumentBuilderFactory.newInstance().apply { isNamespaceAware = true }.newDocumentBuilder().parse(File(path!!))
        val ns = "http://schemas.android.com/apk/res/android"
        val permissions = doc.getElementsByTagName("uses-permission").let { list ->
            (0 until list.length).map { (list.item(it) as Element).getAttributeNS(ns, "name") }
        }
        assertEquals(listOf("android.permission.ACCESS_NETWORK_STATE", "android.permission.INTERNET"), permissions.sorted())
        for (tag in listOf("queries", "uses-permission-sdk-23", "permission", "activity", "service", "receiver", "provider")) {
            assertEquals("no <$tag>", 0, doc.getElementsByTagName(tag).length)
        }
    }
}
