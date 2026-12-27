#pragma once

/*
 * The PS5 stores an FPKG's fake license while installing it, which only works
 * with kstuff loaded.  An FPKG installed without kstuff can still start, but
 * its DLC stays locked.  This adds the missing licenses from the installed
 * packages; existing entries and packages that are not FPKGs are left alone.
 *
 * root is prefixed to every path ("" on the console).  Returns the number of
 * licenses added.
 */
unsigned fpkg_license_repair(const char* root);
