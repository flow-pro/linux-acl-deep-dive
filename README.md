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
