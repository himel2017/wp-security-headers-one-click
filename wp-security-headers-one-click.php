<?php
/**
 * Plugin Name:       WP Security Headers in One Click
 * Plugin URI:        https://github.com/himel2017/wp-security-headers-one-click
 * Description:       Adds the standard browser security headers to your WordPress site in one click, with safe defaults and a built-in checker that shows which headers your site is already sending.
 * Version:           1.0.0
 * Author:            Md Rashedul Islam Siraji
 * Author URI:        https://profiles.wordpress.org/siraji2017/
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       wp-security-headers-one-click
 * Domain Path:       /languages
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

define( 'WSHOC_OPTION', 'wshoc_settings' );

/**
 * The headers this plugin can manage, with safe defaults.
 * HSTS is OFF by default on purpose: enabling it on a site that is not
 * fully HTTPS (including all subdomains) can lock visitors out.
 *
 * @return array<string,array{label:string,default:int,value:callable|string}>
 */
function wshoc_available_headers() {
	return array(
		'x_content_type' => array(
			'label'   => 'X-Content-Type-Options: nosniff',
			'default' => 1,
			'value'   => 'nosniff',
			'header'  => 'X-Content-Type-Options',
		),
		'x_frame'        => array(
			'label'   => 'X-Frame-Options: SAMEORIGIN (stops clickjacking; your own site can still iframe itself)',
			'default' => 1,
			'value'   => 'SAMEORIGIN',
			'header'  => 'X-Frame-Options',
		),
		'referrer'       => array(
			'label'   => 'Referrer-Policy: strict-origin-when-cross-origin',
			'default' => 1,
			'value'   => 'strict-origin-when-cross-origin',
			'header'  => 'Referrer-Policy',
		),
		'permissions'    => array(
			'label'   => 'Permissions-Policy: camera=(), microphone=(), geolocation=()',
			'default' => 1,
			'value'   => 'camera=(), microphone=(), geolocation=()',
			'header'  => 'Permissions-Policy',
		),
		'hsts'           => array(
			'label'   => 'Strict-Transport-Security (HSTS) — ONLY if your whole site, including subdomains, is HTTPS',
			'default' => 0,
			'value'   => 'max-age=31536000; includeSubDomains',
			'header'  => 'Strict-Transport-Security',
		),
	);
}

/**
 * Current settings merged with defaults.
 *
 * @return array<string,int>
 */
function wshoc_get_settings() {
	$saved    = get_option( WSHOC_OPTION, array() );
	$settings = array();
	foreach ( wshoc_available_headers() as $key => $def ) {
		$settings[ $key ] = isset( $saved[ $key ] ) ? (int) $saved[ $key ] : $def['default'];
	}
	return $settings;
}

/**
 * Send the enabled headers on every front-end and admin response.
 */
function wshoc_send_headers() {
	if ( headers_sent() ) {
		return;
	}
	$settings = wshoc_get_settings();
	foreach ( wshoc_available_headers() as $key => $def ) {
		if ( ! empty( $settings[ $key ] ) ) {
			// Never send HSTS over plain HTTP — browsers ignore it, and it signals a misconfiguration.
			if ( 'hsts' === $key && ! is_ssl() ) {
				continue;
			}
			header( $def['header'] . ': ' . $def['value'] );
		}
	}
}
add_action( 'send_headers', 'wshoc_send_headers' );

/**
 * Settings page.
 */
function wshoc_register_page() {
	add_options_page(
		__( 'Security Headers', 'wp-security-headers-one-click' ),
		__( 'Security Headers', 'wp-security-headers-one-click' ),
		'manage_options',
		'wshoc-settings',
		'wshoc_render_page'
	);
}
add_action( 'admin_menu', 'wshoc_register_page' );

/**
 * Register the setting.
 */
function wshoc_register_setting() {
	register_setting(
		'wshoc_group',
		WSHOC_OPTION,
		array(
			'type'              => 'array',
			'sanitize_callback' => 'wshoc_sanitize',
			'default'           => array(),
		)
	);
}
add_action( 'admin_init', 'wshoc_register_setting' );

/**
 * Sanitize: only known keys, only 0/1.
 *
 * @param mixed $input Raw input.
 * @return array<string,int>
 */
function wshoc_sanitize( $input ) {
	$input = is_array( $input ) ? $input : array();
	$out   = array();
	foreach ( array_keys( wshoc_available_headers() ) as $key ) {
		$out[ $key ] = empty( $input[ $key ] ) ? 0 : 1;
	}
	return $out;
}

/**
 * Check what headers the home page is actually sending right now.
 * Uses a loopback request; returns null when the check cannot run.
 *
 * @return array<string,string>|null Map of header name => value ('' when missing).
 */
function wshoc_check_current_headers() {
	$response = wp_remote_head(
		home_url( '/' ),
		array(
			'timeout'     => 10,
			'redirection' => 0,
		)
	);
	if ( is_wp_error( $response ) ) {
		return null;
	}
	$found = array();
	foreach ( wshoc_available_headers() as $def ) {
		$found[ $def['header'] ] = (string) wp_remote_retrieve_header( $response, strtolower( $def['header'] ) );
	}
	return $found;
}

/**
 * Render the settings + checker page.
 */
function wshoc_render_page() {
	if ( ! current_user_can( 'manage_options' ) ) {
		return;
	}
	$settings = wshoc_get_settings();
	$current  = wshoc_check_current_headers();
	?>
	<div class="wrap">
		<h1><?php esc_html_e( 'Security Headers in One Click', 'wp-security-headers-one-click' ); ?></h1>

		<h2><?php esc_html_e( 'What your site is sending now', 'wp-security-headers-one-click' ); ?></h2>
		<?php if ( null === $current ) : ?>
			<p><?php esc_html_e( 'The checker could not reach your home page from the server (loopback request failed), so it cannot report live headers. The settings below still apply.', 'wp-security-headers-one-click' ); ?></p>
		<?php else : ?>
			<table class="widefat striped" style="max-width:760px;">
				<thead><tr><th><?php esc_html_e( 'Header', 'wp-security-headers-one-click' ); ?></th><th><?php esc_html_e( 'Status', 'wp-security-headers-one-click' ); ?></th></tr></thead>
				<tbody>
				<?php foreach ( $current as $name => $value ) : ?>
					<tr>
						<td><code><?php echo esc_html( $name ); ?></code></td>
						<td><?php echo '' !== $value ? '&#9989; ' . esc_html( $value ) : '&#10060; ' . esc_html__( 'Not sending', 'wp-security-headers-one-click' ); ?></td>
					</tr>
				<?php endforeach; ?>
				</tbody>
			</table>
			<p class="description"><?php esc_html_e( 'Another plugin, your theme, or your server may already send some headers — that is fine. This plugin only adds the ones you enable below; duplicates are the server\'s responsibility to merge.', 'wp-security-headers-one-click' ); ?></p>
		<?php endif; ?>

		<h2><?php esc_html_e( 'Settings', 'wp-security-headers-one-click' ); ?></h2>
		<form method="post" action="options.php">
			<?php settings_fields( 'wshoc_group' ); ?>
			<table class="form-table" role="presentation">
				<?php foreach ( wshoc_available_headers() as $key => $def ) : ?>
				<tr>
					<th scope="row"><?php echo esc_html( $def['header'] ); ?></th>
					<td>
						<label>
							<input type="checkbox" name="<?php echo esc_attr( WSHOC_OPTION ); ?>[<?php echo esc_attr( $key ); ?>]" value="1" <?php checked( $settings[ $key ], 1 ); ?>>
							<?php echo esc_html( $def['label'] ); ?>
						</label>
					</td>
				</tr>
				<?php endforeach; ?>
			</table>
			<?php submit_button(); ?>
		</form>
	</div>
	<?php
}

/**
 * Settings link on the plugins list.
 *
 * @param array $links Existing links.
 * @return array
 */
function wshoc_action_links( $links ) {
	array_unshift( $links, '<a href="' . esc_url( admin_url( 'options-general.php?page=wshoc-settings' ) ) . '">' . esc_html__( 'Settings', 'wp-security-headers-one-click' ) . '</a>' );
	return $links;
}
add_filter( 'plugin_action_links_' . plugin_basename( __FILE__ ), 'wshoc_action_links' );
