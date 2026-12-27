// A directory that grows until its index bitmap leaves the MFT record. Windows expects that bitmap to be
// initialized up to its size: chkdsk reports the $I30 index as damaged otherwise.
#include "config.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "attrib.h"
#include "dir.h"
#include "index.h"
#include "inode.h"
#include "volume.h"

static ntfschar i30[] = {const_cpu_to_le16('$'), const_cpu_to_le16('I'), const_cpu_to_le16('3'),
                         const_cpu_to_le16('0'), const_cpu_to_le16('\0')};

enum { NAME = 200 };

static int add_name(ntfs_inode *dir, unsigned number) {
    static char space[sizeof(FILE_NAME_ATTR) + NAME * sizeof(ntfschar)] __attribute__((aligned(8)));
    FILE_NAME_ATTR *name = (FILE_NAME_ATTR *)space;
    char digits[16];
    memset(space, 0, sizeof space);
    name->parent_directory = MK_LE_MREF(dir->mft_no, le16_to_cpu(dir->mrec->sequence_number));
    name->file_name_length = NAME;
    name->file_name_type = FILE_NAME_POSIX;
    snprintf(digits, sizeof digits, "%010u", number * 2654435761u); // spread, so that index blocks split
    for (int i = 0; i < NAME; ++i)
        name->file_name[i] = cpu_to_le16(i < 10 ? digits[i] : 'x');
    return ntfs_index_add_filename(dir, name, MK_MREF(FILE_first_user, 1));
}

int main(void) {
    char image[] = "/tmp/wt-index-bitmap-XXXXXX", command[256];
    int fd = mkstemp(image);
    if (fd < 0 || ftruncate(fd, 512 << 20)) {
        perror("image");
        return 1;
    }
    close(fd);
    snprintf(command, sizeof command, "mkntfs -q -F -f %s > /dev/null 2>&1", image);
    if (system(command) != 0) {
        fprintf(stderr, "no working mkntfs: skipped\n");
        unlink(image);
        return 77;
    }
    int bad = 1, checked = 0;
    ntfs_volume *volume = ntfs_mount(image, 0);
    ntfs_inode *root = volume ? ntfs_inode_open(volume, FILE_root) : NULL;
    ntfschar leaf[] = {const_cpu_to_le16('d')};
    ntfs_inode *dir = root ? ntfs_create(root, const_cpu_to_le32(0), leaf, 1, S_IFDIR) : NULL;
    if (!dir) {
        perror("directory");
        goto out;
    }
    bad = 0;
    for (unsigned i = 1; i <= 60000 && checked < 40 && !bad; ++i) {
        if (add_name(dir, i)) {
            perror("name");
            bad = 1;
            break;
        }
        if (i % 50)
            continue;
        ntfs_attr *bitmap = ntfs_attr_open(dir, AT_BITMAP, i30, 4);
        if (!bitmap)
            continue; // the index is still in the MFT record
        if (NAttrNonResident(bitmap)) {
            ++checked;
            if (bitmap->initialized_size != bitmap->data_size) {
                fprintf(stderr, "after %u names: %lld of %lld bytes initialized\n", i,
                        (long long)bitmap->initialized_size, (long long)bitmap->data_size);
                bad = 1;
            }
        }
        ntfs_attr_close(bitmap);
    }
    if (!bad && !checked) {
        fprintf(stderr, "the bitmap never left the MFT record\n");
        bad = 1;
    }
out:
    if (dir)
        ntfs_inode_close(dir);
    if (root)
        ntfs_inode_close(root);
    if (volume)
        ntfs_umount(volume, FALSE);
    unlink(image);
    return bad;
}
