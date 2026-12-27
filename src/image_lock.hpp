// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

// Who may use an image file at the same time. Everything wintool opens says that
// it reads the file, or writes it too; that keeps nobody out by itself. A file
// that is served as a block device (`disk serve`) also refuses others, and is
// refused while others use it.
namespace wt_lock {
enum class Use { read, write };
// Marks the open file `fd` for as long as it is open. Throws disk_in_use when
// somebody refuses this use, or, while serve() is in effect, when somebody uses
// the file in a way this process refuses.
void use(int fd, Use how);
// From now on files opened to read refuse writers, and files opened to write
// refuse everybody: also QEMU, by its own rules, and crosvm (flock).
void serve();
} // namespace wt_lock
