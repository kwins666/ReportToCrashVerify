/* Minimal public-API libFuzzer driver template.
 *
 * Replace the body with the normal API call for the suspected path.  Do not
 * embed a known trigger, public PoC bytes, or report-derived payload.  Keep
 * ownership/NUL-termination/resource-limit rules of the API correct.
 */
#include <stddef.h>
#include <stdint.h>

/* Include the project's public header(s) here. */
/* #include "example.h" */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0 || size > 4096)
        return 0;

    /* Call the public API in its normal contract.  Example:
     *   example_value *v = example_parse(data, size);
     *   example_free(v);
     */
    (void)data;
    (void)size;
    return 0;
}
