# Linux Access Hardening: Granular Access Control with POSIX ACLs

**English** | [Українська](README.uk.md)

A hands-on breakdown of configuring granular access control in Linux using traditional permissions (`chmod`, `SGID`) and Access Control Lists (**ACLs**). This project is built on the **Principle of Least Privilege** and **Zero Trust** security models.

**Environment & Tools:** Ubuntu Linux • `setfacl` / `getfacl` • `SGID` • `sudo -u ... sh -c`

## Key Technical Highlights

- **Directory protection against file deletion (`2750`):** Explicitly restricted group permissions on the project directory to `r-x` with the `SGID` bit enabled—team members can traverse and work inside the directory, but cannot delete `README` or another user's scripts.
  
- **Deep dive into `mask::` and `#effective` mechanics:** Demonstrated how the default `touch` creation mode interacts with `default:mask::r-x`, and why granting `w` permission to a single user causes `setfacl` to automatically recalculate the mask to `rwx`—implicitly exposing execute (`x`) permissions to future group members without individual ACL entries.
  
- **Preventing privilege creep for future group members:** Explicitly pinned `g::r--` so newly added group members (`user4`) inherit strictly `read-only` access without unintended privileges.
  
- **Comprehensive positive and negative testing:** Verified access controls not only for core project members (`user1`–`user3`), but also for a newly added group member (`user4`) and an external user in the `others` category (`user5`).
  
- **Experimental proof of implicit privilege escalation (`test_trap.sh`):** Demonstrated in practice how standard POSIX `mask::` recalculation leads to implicit privilege escalation—granting write access (`rw-`) to `user4` without explicitly pinning `g::r--` automatically expands `mask::` to `rwx`, allowing a newly added group member (`user5`) to execute the script without `chmod +x` or explicit user ACL entries.
  
- **Shell execution nuances during permission auditing:** Explained why wrapping test commands in quotes via `sudo -u <user> sh -c '...'` is critical for accurate auditing (otherwise output redirection `>>` is evaluated by the current shell before `sudo` switches context) .

## Scenario & Technical Requirements

This lab addresses a classic Linux server administration and hardening task: isolating a shared workspace for a small development team (`user1`, `user2`, `user3`) so they can collaborate on a project without interfering with each other's files or exposing data to unauthorized system users.

**Implementation Requirements:**
* Create 3 users (`user1`, `user2`, `user3`) and a shared project directory accessible exclusively to them (and `root`).
* Create 3 files inside the directory: `README`, `script1.sh`, and `script2.sh`.
* **Access to `README`:** All three users can read the file; only `user3` can modify it.
* **Access to scripts:** All three users can read both files, but only `user1` can modify `script1.sh`, and only `user2` can modify `script2.sh`.

## Step-by-Step Implementation

### 1. Create the three project users

```bash
sudo useradd user1
sudo useradd user2
sudo useradd user3
```

<img src="images/01_useradd_user_1_2_3.jpg" alt="Creating three users: user1, user2, and user3" width="600">

### 2. Create a dedicated project group (`project_team`)

To keep my primary user group isolated, we create a separate `project_team` group dedicated exclusively to this workspace:

```bash
sudo groupadd project_team
```

### 3. Add the users to the group

```bash
sudo usermod -aG project_team user1
sudo usermod -aG project_team user2
sudo usermod -aG project_team user3
```

<img src="images/02_groupadd_and_usermod_aG_user_1 _2_3.jpg" alt="Creating the project_team group and adding users" width="600">

### 4. Create the `our_project` directory inside `/opt`

```bash
sudo mkdir /opt/our_project
```

By default, newly created directories are owned by the user who created them, so `sudo mkdir` assigns ownership to `root:root`. We update this immediately in the next step.

### 5. Assign directory ownership and group

Set my account (`olesiash`) as the directory owner and `project_team` as the owning group:

```bash
sudo chown olesiash:project_team /opt/our_project
```

### 6. Enable the SGID bit and restrict access for others (`2750`)

* **SGID (`2`):** Ensures every new file created inside the directory automatically inherits the `project_team` group.
* **Permissions (`750`):** Full access (`rwx`) for the owner, `r-x` for the group (allowing members to enter the directory and list files, while blocking them from deleting `README` or teammates' scripts), and zero access (`---`) for `others`.

```bash
sudo chmod 2750 /opt/our_project
```

<img src="images/03_mkdir_chown_chmod.jpg" alt="Running mkdir, chown, and chmod 2750" width="700">

### 7. Configure default ACL rules on the directory

Since most team members only require read access, we apply a default ACL template to the directory granting `r--` to each user in accordance with the Principle of Least Privilege:

```bash
sudo setfacl -d -m u:user1:r--,u:user2:r--,u:user3:r-- /opt/our_project
```

<img src="images/04_setfacl_d_m_and_getfacl.jpg" alt="Setting default ACL rules on the project directory" width="800">

### 8. Create the project files and analyze `#effective:r--`

```bash
touch /opt/our_project/README /opt/our_project/script1.sh /opt/our_project/script2.sh
```

Thanks to `SGID`, all three files inherit the `project_team` group, and the default ACL automatically assigns individual `r--` permissions to `user1`, `user2`, and `user3`.

Inspecting the permissions with `getfacl` reveals the **`#effective:r--`** tag next to `group::r-x`:

<img src="images/05_touch_files_and_getfacl.jpg" alt="Creating project files and inspecting permissions with getfacl" width="800">

**Why this happens:**
* When default ACLs were applied in Step 7, `setfacl` copied the directory's current group permissions into the inheritance template (`default:group::r-x` and `default:mask::r-x`).
* The `touch` command creates regular files with a base mode of `0666` (`rw-rw-rw-`, without the execute bit `x`).
* Linux intersects this base mode with `default:mask::r-x`, narrowing the file's mask to `mask::r--`. Acting as an upper permission ceiling, the mask restricts the group's effective permissions from `r-x` down to `r--` (`#effective:r--`).

From a security standpoint, this provides a built-in safeguard: if a new user is added to `project_team`, their access to newly created files defaults to read-only—without an unintended execute (`x`) bit. This enforces the **Principle of Least Privilege**, aligns with **Zero Trust**, and reduces the attack surface against unauthorized script execution.

### 9. Grant granular write permissions (`rw-`)

Next, we assign write permissions strictly to the designated owners of each file:

```bash
sudo setfacl -m g::r--,u:user3:rw- /opt/our_project/README
sudo setfacl -m g::r--,u:user1:rw- /opt/our_project/script1.sh
sudo setfacl -m g::r--,u:user2:rw- /opt/our_project/script2.sh
```

<img src="images/06_setfacl_gr_README_and_getfacl.jpg" alt="Granting user3 rw- on README with g::r-- pinned and verifying with getfacl" width="700">

* `group::r--` — base group permissions are explicitly locked to read-only;
* `user:user3:rw-` — only `user3` is permitted to modify `README`;
* `mask::rw-` — the mask permits `rw-` for named ACL entries without elevating base group permissions;
* `other::---` — external users have zero access.

<img src="images/07_setfacl_gr_script1_and_getfacl.jpg" alt="Granting user1 rw- on script1.sh with g::r-- pinned" width="700">
<img src="images/08_setfacl_gr_script2_and_getfacl.jpg" alt="Granting user2 rw- on script2.sh with g::r-- pinned" width="700">

**Critical detail regarding `g::r--`:** Whenever `w` permission is granted to a specific user on a file, `setfacl` automatically recalculates `mask::` to `rwx`. As a result, the `#effective:r--` restriction disappears, and `group::` reverts to its underlying `r-x` permissions.

To prevent this and guarantee that any future `project_team` members receive strictly read-only access, we explicitly include **`g::r--`** to hard-lock the base group entry at `r--`.

## Testing & Verification

### 1. Verify permissions for `user1`, `user2`, and `user3`

Confirming compliance with the requirements—each user can write to their assigned file (`rw-`) and receives `Permission denied` when attempting to modify another user's file:

```bash
sudo -u user1 sh -c 'echo "edit by user1" >> /opt/our_project/script1.sh'
sudo -u user1 sh -c 'echo "fail" >> /opt/our_project/script2.sh'
sudo -u user1 sh -c 'echo "fail" >> /opt/our_project/README'
```

<img src="images/09_test_by_user1.jpg" alt="Testing access permissions for user1" width="800">
<img src="images/10_test_by_user2.jpg" alt="Testing access permissions for user2" width="800">
<img src="images/11_test_by_user3.jpg" alt="Testing access permissions for user3" width="800">

### 2. Simulate onboarding a new group member (`user4`)

Add a new user solely to the `project_team` group (with no individual ACL entries):

```bash
sudo useradd user4
sudo usermod -aG project_team user4
```

This demonstrates that `group::r--` combined with directory mode `2750` allows a standard team member to read project files while blocking modification, execution, deletion, or relocation.

#### Run access control tests

```bash
sudo -u user4 ls -lah /opt/our_project/
sudo -u user4 cat /opt/our_project/README
sudo -u user4 sh -c 'echo "overwrite" >> /opt/our_project/README'
sudo -u user4 mv /opt/our_project/script1.sh /tmp/moved_script.sh
sudo -u user4 rm /opt/our_project/script1.sh
sudo -u user4 /opt/our_project/script1.sh
```

<img src="images/12_test_by_user4_in_group_project_team.jpg" alt="Testing user4 in project_team without individual ACL rules" width="800">

* `user4` can list the directory contents and read `README`—read permissions work as intended.
* Attempts by `user4` to overwrite or delete `README` fail with `Permission denied`:
  * Writing is blocked because `g::r--` is explicitly set on the file.
  * Deletion and moving are blocked because `/opt/our_project` has mode `2750` (the group lacks write `w` permission on the parent directory).

> **Technical nuances in `user4` test output:**
> ```bash
> sudo -u user4 rm /opt/our_project/script1.sh
> sudo -u user4 /opt/our_project/script1.sh
> ```
> 1. **`rm` confirmation prompt:** Before attempting deletion, `rm` checks the file's permissions (`r--`) and warns that it is write-protected. After confirming with `y`, the kernel blocks the `unlink` syscall with `Permission denied` because the group lacks write (`w`) access to `/opt/our_project`.
> 2. **Direct `sudo` vs. `sh -c` execution:** `sudo` refuses to invoke a target file that lacks any execute bit (`-rw-rw----+`), returning `command not found`. Wrapping the call inside `sh -c '...'` forces the shell to attempt execution directly, confirming the kernel-level `Permission denied` enforcement.

### 3. Create an external user (`user5`) and test `others` isolation (`---`)

```bash
sudo useradd user5
# Test directory listing, reading, file creation, appending, and script execution
sudo -u user5 ls -lah /opt/our_project
sudo -u user5 cat /opt/our_project/README
sudo -u user5 touch /opt/our_project/test_write
sudo -u user5 sh -c 'echo "test" >> /opt/our_project/README'
sudo -u user5 sh -c '/opt/our_project/script1.sh'
# Attempt to copy or move a file to /tmp
sudo -u user5 cp /opt/our_project/README /tmp/stolen_readme
sudo -u user5 mv /opt/our_project/README /tmp/moved_readme
```

<img src="images/13_test_by_user5_in_group_others.jpg" alt="Testing user5 in the others category" width="700">

## Experiment: Automatic ACL `mask::` Recalculation & Implicit Privilege Escalation (`test_trap.sh`)

This stage demonstrates why explicitly pinning `g::r--` is mandatory when granting granular permissions to individual users. Omitting `g::r--` triggers automatic mask recalculation (`mask::rwx`), silently breaking the intended access model and exposing an implicit execute (`x`) permission to the entire group.

The most dangerous aspect is its delayed impact: the flaw does not manifest at configuration time, but surfaces later when new members join the group without dedicated ACL restrictions.

**Baseline state prior to the experiment:**
- **`user1`, `user2`, `user3`** — members of `project_team` with individual ACL entries (`u:...`) and `g::r--` pinned on existing files.
- **`user4`** — member of `project_team` with no named ACL entries, inheriting base group permissions (`r--`).
- **`user5`** — external user outside `project_team`, falling under `other::---` with zero project access.

---

#### Experiment Walkthrough

1. **Create a fresh file, add a test script, and verify execution as the owner:**
   ```bash
   touch /opt/our_project/test_trap.sh
   echo '#!/usr/bin/bash' > /opt/our_project/test_trap.sh
   echo 'echo "Script run as: $(whoami)"' >> /opt/our_project/test_trap.sh
   bash /opt/our_project/test_trap.sh
   ```
   The script runs cleanly as the owner (`olesiash`).

2. **Record the initial ACL state of the file:**
   ```bash
   getfacl /opt/our_project/test_trap.sh
   ```
   **Result:** `group::r-x #effective:r--` and `mask::r--`. At this point, the group is safely restricted to read-only access.

<img src="images/14_touch_test_trap_and_getfacl.jpg" alt="Creating test_trap.sh and checking initial getfacl output" width="800">

3. **Grant granular permissions to `user4` WITHOUT pinning `g::r--`:**
   ```bash
   setfacl -m u:user4:rw- /opt/our_project/test_trap.sh
   getfacl /opt/our_project/test_trap.sh
   ```

**Result:** The mask expands to `mask::rwx`, and the `#effective:r--` restriction next to `group::r-x` vanishes. Group members without explicit user ACL entries now hold `r-x` (read + execute) permissions.

<img src="images/15_setfacl_without_gr.jpg" alt="Automatic recalculation to mask::rwx without pinning g::r--" width="700">

   > **For comparison:** Here is the `getfacl` output when `g::r--` is properly pinned—even with an active mask, base group permissions remain strictly locked at `group::r--`:
   >
   > <img src="images/06_setfacl_gr_README_and_getfacl.jpg" alt="Secure ACL configuration with g::r-- pinned" width="700">

4. **Add a new user (`user5`) to the group and verify privilege escalation:**
   ```bash
   sudo usermod -aG project_team user5
   getent group project_team
   sudo -u user5 /opt/our_project/test_trap.sh
   ```

<img src="images/16_user5_run_test_trap.jpg" alt="Executing test_trap.sh as user5 due to mask recalculation" width="700">

---

**Result:** `Script run as: user5`. Even though `user5` was never granted individual ACL permissions and `chmod +x` was never run, `user5` successfully executed the file due to the automatic `mask::` recalculation.

**Experiment Conclusion:** Granting individual write access (`rw-`) to `user4` without explicitly pinning `g::r--` caused `mask::` to expand to `rwx`. Consequently, a fifth user (`user5`) who simply joined the group afterward gained unintended **Privilege Escalation** (an implicit execute `x` bit).

By contrast, in our earlier test, `user4` was also added strictly to the group without personal ACL entries. Because `g::r--` had been explicitly pinned when assigning permissions to `user1`–`user3`, `user4` inherited strictly read-only group permissions (`r--`) and was blocked from executing `script1.sh`.

## Summary of ACL Mechanics: How `mask::` Recalculation Works

The minimum required group permissions on the shared project directory are `r-x`—without the execute (`x`) bit, group members cannot traverse into the directory (`cd`).

1. **Initialization via `default` ACLs (Principle of Least Privilege):**
   We define an inheritance template granting read-only access to the initial team members:
   ```bash
   sudo setfacl -d -m u:user1:r--,u:user2:r--,u:user3:r-- /opt/our_project
   ```
   When new files are subsequently created (`touch /opt/our_project/README /opt/our_project/script1.sh /opt/our_project/script2.sh`), Linux generates a restrictive `mask::r--`. This mask caps the inherited `group::r-x` entry to read-only **without overwriting** the underlying group entry, as evidenced by `#effective:r--`:

<img src="images/05_touch_files_and_getfacl.jpg" alt="Creating files and verifying #effective:r-- with getfacl" width="800">

2. **Secure Approach (Pinning `g::r--`):**
   When granting write access to an individual user alongside `g::r--`, the `#effective` label disappears and the mask becomes `rw-`, while base group permissions remain hard-locked to read-only (`group::r--`):
   ```bash
   sudo setfacl -m g::r--,u:user3:rw- /opt/our_project/README
   ```

<img src="images/06_setfacl_gr_README_and_getfacl.jpg" alt="Granting user3 rw- on README with g::r-- pinned" width="700">

3. **Insecure Approach (Omitting `g::r--` — Implicit Privilege Escalation):**
   If individual write permissions are granted without pinning the group entry, `setfacl` automatically expands the mask to `mask::rwx`, lifting the ceiling on the underlying `group::r-x` entry:
   ```bash
   setfacl -m u:user4:rw- /opt/our_project/test_trap.sh
   ```
   In this state, any new user added to the group (`user5`) automatically inherits read and execute (`r-x`) permissions on files in the directory. Worse, if such a user is later granted write access under the false assumption that the group is read-only, they end up with full `rwx` privileges:

<img src="images/16_user5_run_test_trap.jpg" alt="Unauthorized script execution by user5" width="700">

## Key Takeaways

1. **Enforcing the Principle of Least Privilege with ACLs requires explicitly pinning `g::r--`.**
   In POSIX ACLs, `mask::` is a dynamic upper bound that recalculates whenever permissions change. Granting write (`w`) access to a named user (`u:user4:rw-`) **without** `g::r--` on a file whose `group::` entry is `r-x` expands the mask to `mask::rwx`, activating the execute (`x`) bit for the base group.
   
2. **Automatic `mask::` recalculation creates a latent Privilege Escalation vector.**
   The primary risk lies in its delayed effect: existing users with named ACL entries are unaffected, but every future member added to the group silently inherits execute (`x`) permissions on affected files.
   
3. **Architectural separation of duties: directories govern file existence, while file ACLs govern file content.**
   Removing write (`w`) access for the group on `/opt/our_project` (`2750`) protects files from deletion or renaming even by team members, while the directory's execute (`x`) bit strictly governs traversal (`cd`).
   
4. **Command shell isolation is mandatory for accurate permission auditing.**
   The invoking shell expands wildcards (`*`) and evaluates redirection operators (`>>`) *before* `sudo` switches user context. Always isolate audit commands inside `sudo -u <user> sh -c '...'` and pass explicit file paths rather than globbing patterns.

## Use Cases & Scalability

This architecture—combining local system accounts, the `SGID` bit, and explicit `setfacl` rules—is well-suited for **small engineering teams, SMB environments, or standalone isolated servers**.
