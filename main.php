<?php
/**
 * Plugin Name: WordPress Gatekeeper
 * Description: ตรวจสอบ วิเคราะห์คำขอ ปิดกั้นคำขอ | Analyze and Block HTTP Requests
 * Author: Jirakit Pawnsakunrungrot
 * Author URI: https://www.linkedin.com/in/sunny-jirakit
 * Plugin URI: https://github.com/sunny420x/wordpress-gatekeeper
 * GitHub Plugin URI: https://github.com/sunny420x/wordpress-gatekeeper
 * Version: 1.0.0
 * Primary Branch: master
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

register_activation_hook( __FILE__, 'gatekeeper_create_db_tables' );
add_action( 'plugins_loaded', 'gatekeeper_process_and_log_request', 1 );

// Create custom database tables on activation
function gatekeeper_create_db_tables() {
    global $wpdb;
    $charset_collate = $wpdb->get_charset_collate();

    $table_logs = $wpdb->prefix . 'gatekeeper_logs';
    $table_blocks = $wpdb->prefix . 'gatekeeper_blocks';

    $sql1 = "CREATE TABLE $table_logs (
        id bigint(20) NOT NULL AUTO_INCREMENT,
        time datetime DEFAULT CURRENT_TIMESTAMP NOT NULL,
        ip varchar(45) NOT NULL,
        url text NOT NULL,
        method varchar(10) NOT NULL,
        user_agent text NOT NULL,
        PRIMARY KEY  (id)
    ) $charset_collate;";

    $sql2 = "CREATE TABLE $table_blocks (
        id bigint(20) NOT NULL AUTO_INCREMENT,
        ip_or_range varchar(45) NOT NULL,
        type enum('single', 'range') NOT NULL,
        PRIMARY KEY  (id),
        UNIQUE KEY ip_or_range (ip_or_range)
    ) $charset_collate;";

    require_once ABSPATH . 'wp-admin/includes/upgrade.php';
    dbDelta( $sql1 );
    dbDelta( $sql2 );
}

// Check blocks and log the request
function gatekeeper_process_and_log_request() {
    if ( is_admin() && ( ! defined( 'DOING_AJAX' ) || ! DOING_AJAX ) ) {
        return; // Don't block admins or log backend admin pages to save space
    }

    global $wpdb;
    $ip = $_SERVER['REMOTE_ADDR'];

    // 1. Check if IP is blocked
    $blocks = $wpdb->get_results( "SELECT * FROM {$wpdb->prefix}gatekeeper_blocks" );
    foreach ( $blocks as $block ) {
        if ( $block->type === 'single' && $ip === $block->ip_or_range ) {
            gatekeeper_block_execution();
        } elseif ( $block->type === 'range' && gatekeeper_ip_in_range( $ip, $block->ip_or_range ) ) {
            gatekeeper_block_execution();
        }
    }

    // 2. Log the request
    $wpdb->insert(
        $wpdb->prefix . 'gatekeeper_logs',
        array(
            'ip'         => $ip,
            'url'        => esc_url_raw( $_SERVER['REQUEST_URI'] ),
            'method'     => sanitize_text_field( $_SERVER['REQUEST_METHOD'] ),
            'user_agent' => sanitize_text_field( $_SERVER['HTTP_USER_AGENT'] ?? '' ),
        )
    );
}

// Helper: Check if IP matches a CIDR range (e.g., 192.168.1.0/24)
function gatekeeper_ip_in_range( $ip, $range ) {
    if ( strpos( $range, '/' ) === false ) {
        return false;
    }
    list( $subnet, $bits ) = explode( '/', $range );
    $ip_long = ip2long( $ip );
    $subnet_long = ip2long( $subnet );
    $mask = -1 << ( 32 - $bits );
    $subnet_long &= $mask;
    return ( $ip_long & $mask ) == $subnet_long;
}

function gatekeeper_block_execution() {
    status_header( 403 );
    nocache_headers();
    die( '<h1>403 Forbidden</h1><p>Your IP address has been blocked by the administrator.</p>' );
}

// Add Dashboard Menu
add_action( 'admin_menu', 'gatekeeper_add_admin_menu' );

function gatekeeper_add_admin_menu() {
    add_menu_page(
        'Gate Keeper ตรวจสอบและวิเคราะห์คำขอ',
        'Gate Keeper ตรวจสอบคำขอ',
        'manage_options',
        'gatekeeper-firewall',
        'gatekeeper_admin_page',
        'dashicons-shield',
        85
    );
}

// Handle Form Actions (Blocking/Unblocking)
add_action( 'admin_init', 'gatekeeper_handle_admin_actions' );

function gatekeeper_handle_admin_actions() {
    if ( ! current_user_can( 'manage_options' ) ) {
        return;
    }
    global $wpdb;
    $table_blocks = $wpdb->prefix . 'gatekeeper_blocks';

    // Handle Manual Block
    if ( isset( $_POST['gatekeeper_add_block'] ) && check_admin_referer( 'gatekeeper_block_action' ) ) {
        $input = sanitize_text_field( $_POST['block_target'] );
        $type = ( strpos( $input, '/' ) !== false ) ? 'range' : 'single';
        $wpdb->replace( $table_blocks, array( 'ip_or_range' => $input, 'type' => $type ) );
    }

    // Handle Quick Action Block from Log List
    if ( isset( $_GET['action'] ) && $_GET['action'] === 'block_ip' && isset( $_GET['ip'] ) ) {
        check_admin_referer( 'gatekeeper_quick_block_' . $_GET['ip'] );
        $ip = sanitize_text_field( $_GET['ip'] );
        $wpdb->replace( $table_blocks, array( 'ip_or_range' => $ip, 'type' => 'single' ) );
        wp_redirect( admin_url( 'admin.php?page=gatekeeper-firewall' ) );
        exit;
    }

    // Handle Unblock Action
    if ( isset( $_GET['action'] ) && $_GET['action'] === 'unblock' && isset( $_GET['id'] ) ) {
        check_admin_referer( 'gatekeeper_unblock_' . $_GET['id'] );
        $wpdb->delete( $table_blocks, array( 'id' => intval( $_GET['id'] ) ) );
        wp_redirect( admin_url( 'admin.php?page=gatekeeper-firewall' ) );
        exit;
    }
}

// Dashboard Page HTML layout
function gatekeeper_admin_page() {
    global $wpdb;
    ?>
        <style>
        .white-label-zone {
            width: calc(100% + 20px);
            height: auto;
            background: #fff;
            display: flex;
            margin: 0 0 0 -20px;
        }
        .white-label-zone h1,p {
            padding: 0 20px;
        }
        .leftside {
            background: #f8f8f8; 
            width: 350px;
            height: max-content;
        }
        .leftside a {
            padding: 15px 30px;
            font-size: 14px;
            background: #f5f5f5;
            color: #111;
            transition: .2s ease-in-out;
            width: 100%;
            height: auto;
            display: inline-block;
            text-decoration: none;
        }
        .leftside a:hover {
            background: #fff;
        }
        .leftside a.active {
            leftside: #fff;
        }
        .leftside h2 {
            margin: 0; 
            padding: 10px;
            font-size: 14px;
            background: #009FE3;
            color: #fff;
        }
        .container {
            background: #fff; 
            width: 1200px;
        }
        .container h1 {
            display: block;
            font-size: 14px;
            padding: 10px 15px;
            margin: 0 0 20px 0;
            background: #555;
            color: #fff;
        }
        .container p {
            padding: 10px 0;
            margin: 0;
        }
        a.menu-btn {
            width: 100%; 
            padding: 5px !important; 
            font-size: 14px !important;
        }
        @media print {
            .no-print {
                display: none !important;
            }
            .container {
                width: 100%;
            }
            .container h1 {
                color: #000;
            }
        }
    </style>
    <div class="white-label-zone no-print">
        <span style="padding: 40px 10px 40px 40px;float: left;font-size: 60px;">🚫</span>
        <div style="padding: 20px 0;">
            <h1>WordPress Gate Keeper</h1>
            <p>ตรวจสอบและวิเคราะห์คำขอ HTTP Requests บล็อก IP, Subnet และประเทศง่าย ๆ เพิ่มความปลอดภัยและลดการประมวลผลจากคำขอที่ไม่มีประโยชน์
            <br>
            <strong>Github Repository:</strong> <a href="https://github.com/sunny420x/wordpress-gatekeeper" target="_blank">https://github.com/sunny420x/wordpress-gatekeeper</a>
            </p>
        </div>
    </div>
    <div class="wrap" style="display: flex;">
        <div class="leftside no-print">
            <h2>Gate Keeper</h2>
            <a href="<?=admin_url("admin.php?page=gatekeeper-firewall&option=traffic")?>" <?php if(isset($_GET['option']) && $_GET['option'] == "traffic") { echo "class='active'"; } ?>>🚦 คำขอในระบบ (HTTP Traffic)</a>
            <a href="<?=admin_url("admin.php?page=gatekeeper-firewall&option=block")?>" <?php if(isset($_GET['option']) && $_GET['option'] == "block") { echo "class='active'"; } ?>>⛔ การปิดกั้นคำขอ (Requests Blacklist)</a>
            <a href="<?=admin_url("admin.php?page=gatekeeper-firewall&option=settings")?>" <?php if(isset($_GET['option']) && $_GET['option'] == "settings") { echo "class='active'"; } ?>>🛠️ ตั้งค่าระบบ</a>
            <a href="<?=admin_url("admin.php?page=gatekeeper-firewall")?>" <?php if(!isset($_GET['option'])) { echo "class='active'"; } ?>>📖 คู่มือการใช้งานระบบ</a>
        </div>
        <div class="container">
            <?php
            if(isset($_GET['option']) && $_GET['option'] == "block") {
            ?>
            <h1>Firewall & Traffic Log</h1>
            <div style="padding: 0 25px 25px 25px;">
                <div>
                    <h2>บล็อกหมายเลขไอพี และช่วงที่อยู่ไอพี (Block an IP or Range)</h2>
                    <form method="POST" action="">
                        <?php wp_nonce_field( 'gatekeeper_block_action' ); ?>
                        <input type="text" name="block_target" placeholder="e.g. 192.168.1.50 or 192.168.1.0/24" required style="width: 100%; margin-bottom: 10px;">
                        <input type="submit" name="gatekeeper_add_block" class="button button-primary" value="Block Target">
                    </form>
                </div>
                <div>
                    <h2>(Currently Blocked)</h2>
                    <table class="wp-list-table widefat fixed striped" style="margin-bottom: 30px;">
                        <thead>
                            <tr><th>IP / Range</th><th>Type</th><th>Action</th></tr>
                        </thead>
                        <tbody>
                            <?php
                            $blocks = $wpdb->get_results( "SELECT * FROM {$wpdb->prefix}gatekeeper_blocks" );
                            if ( empty( $blocks ) ) { echo '<tr><td colspan="3">No blocked IPs found.</td></tr>'; }
                            foreach ( $blocks as $block ) {
                                $unblock_url = wp_nonce_url( admin_url( 'admin.php?page=gatekeeper-firewall&action=unblock&id=' . $block->id ), 'gatekeeper_unblock_' . $block->id );
                                echo "<tr><td><strong>{$block->ip_or_range}</strong></td><td>{$block->type}</td><td><a href='{$unblock_url}' class='button button-secondary'>Unblock</a></td></tr>";
                            }
                            ?>
                        </tbody>
                    </table>
                </div>
            </div>
            <?php
            } elseif(isset($_GET['option']) && $_GET['option'] == "traffic") {
            ?>
            <h1>คำขอล่าสุด (Recent Traffic Requests)</h1>
            <div style="padding: 0 25px 25px 25px;">
                <table class="wp-list-table widefat fixed striped">
                    <thead>
                        <tr>
                            <th>เมื่อเวลา</th>
                            <th>IP Address</th>
                            <th>Method</th>
                            <th style="width: 700px;">Requested URL</th>
                            <th>จัดการ</th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php
                        $item_per_page = 50 ;
                        $current_page  = max(1, isset($_GET['paged']) ? intval($_GET['paged']) : 1);
                        $offset        = ($current_page - 1) * $item_per_page;

                        // ดึงข้อมูล
                        $logs = $wpdb->get_results($wpdb->prepare(
                            "SELECT * FROM {$wpdb->prefix}gatekeeper_logs ORDER BY id DESC LIMIT %d OFFSET %d", 
                            $item_per_page, 
                            $offset
                        ));

                        // สร้าง URL สำหรับปุ่ม
                        $base_url = admin_url('admin.php?page=gatekeeper-firewall&option=traffic');
                        if ( empty( $logs ) ) { echo '<tr><td colspan="5">No requests captured yet.</td></tr>'; }
                        foreach ( $logs as $log ) {
                            $quick_block_url = wp_nonce_url( admin_url( 'admin.php?page=gatekeeper-firewall&action=block_ip&ip=' . $log->ip ), 'gatekeeper_quick_block_' . $log->ip );
                        ?>
                        <tr>
                            <td><?=$log->time;?></td>
                            <td><?=$log->ip;?></td>
                            <td><strong><?=$log->method;?></strong></td>
                            <td><code><?=urldecode($log->url);?></code></td>
                            <td><a href="<?=$quick_block_url;?>" class="button button-link-delete">Block IP</a></td>
                        </tr>
                        <?php
                        }
                        ?>
                    </tbody>
                </table>
                <div class="pagination" style="display: flex; gap: 10px; margin: 10px 0;">
                    <?php if ($current_page > 1) : ?>
                        <a href="<?= esc_url($base_url . '&paged=' . ($current_page - 1)); ?>" class="button">ก่อนหน้า</a>
                    <?php endif; ?>

                    <span class="button" disabled>หน้า <?= $current_page; ?></span>

                    <?php if (count($logs) === $item_per_page) : ?>
                        <a href="<?= esc_url($base_url . '&paged=' . ($current_page + 1)); ?>" class="button">ถัดไป</a>
                    <?php endif; ?>
                </div>
            </div>
            <?php
            } elseif(isset($_GET['option']) && $_GET['option'] == "settings") {
                global $wpdb;
                $table_logs = $wpdb->prefix . 'gatekeeper_logs';

                if(isset($_GET['action'])) {
                    if($_GET['action'] == "purge_logs") {
                        $wpdb->query("DELETE FROM $table_logs");
                        wp_redirect( admin_url( "admin.php?page=gatekeeper-firewall&option=settings" ) );
                        exit();
                    }
                }

                $logs = $wpdb->get_row("SELECT COUNT(*) as count FROM $table_logs");
            ?>
            <h1>ตั้งค่า WordPress Gate Keeper</h1>
            <div style="padding: 25px 25px 25px 25px;">
                <table class="wp-list-table widefat fixed striped">
                    <thead>
                        <tr>
                            <th>รายการตั้งค่า</th>
                            <th>จัดการ</th>
                        </tr>
                    </thead>
                    <tbody>
                        <tr>
                            <td>ลบ Logs ทั้งหมดในระบบจำนวน <pre><?=$logs->count;?> Records</pre></td>
                            <td>
                                <button class="button button-outline-primary" onclick="if(confirm('คุณต้องการลบ Logs ทั้งหมดหรือไม่ ?')) { window.location.href='admin.php?page=gatekeeper-firewall&option=settings&action=purge_logs'; }">ลบ</button>
                            </td>
                        </tr>
                    </tbody>
                </table>
            </div>
            <?php
            } else {
            ?>
            <h1>WordPress Gate Keeper</h1>
            <div style="padding: 0 25px 25px 25px;">
                <h2>ปลั้กอินนี้คืออะไร ?</h2>
                <p>ปลั้กอิน WordPress Gatekeeper คือ ปลั้กอิน Application Firewall ขนาดเล็กที่สามารถแสดงรายการคำขอทั้งหมดในระบบ จัดการปิดกั้นคำขอจากเลข IP Address รวมถึงทั้ง Subnet Range ได้</p>
                <h2>วิธีการติดตั้ง</h2>
                <p>
                    สามารถติดตั้งปลั้กอินนี้ได้โดยการดาวน์โหลดไฟล์นี้จาก Github หน้านี้ และอัพโหลดลงในหน้า /wp-admin/plugin-install.php หลังจากอัพโหลด 
                    และเปิดใช้งาน (Activate) ระบบจะทำการสร้างตารางและคอลัมน์ใหม่จากตารางเดิมโดยอัตโนมัติ
                </p>
            </div>
            <?php
            }
            ?>
        </div>
    </div>
    <?php
}