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

